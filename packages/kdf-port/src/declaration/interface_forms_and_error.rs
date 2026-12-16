//! Validated domain-label and output-width value objects, closed bounded slot and output form descriptors, plan parameters, member declarations, canonical capability slices, and `KdfDeclarationError` for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use super::interface::{
    KdfContextKind, KdfCrashRepetition, KdfCrossSlotRelation, KdfDomainProfile,
    KdfFinalityDeclaration, KdfIdentifier, KdfInheritedSlotProperty, KdfInputSlot, KdfKeyInputKind,
    KdfOperationMode,
};
pub use super::interface_error::KdfDeclarationError;

pub(super) type InternalAdmissionReturn<T> = Result<T, KdfDeclarationError>;
pub(super) type InternalValidationReturn = Result<(), KdfDeclarationError>;

/// Constructor parameters for [`CustomDomainLabel::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustomDomainLabelConstructorParams {
    /// Candidate custom domain customization string (`1..=256` printable non-padded ASCII bytes outside reserved protocol labels).
    pub label: String,
}

/// Two-arm return type for [`CustomDomainLabel::try_new`].
pub type CustomDomainLabelTryNewReturn = Result<CustomDomainLabel, KdfDeclarationError>;

/// Validated non-empty printable ASCII custom domain customization label disjoint from reserved protocol labels.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustomDomainLabel {
    pub(super) label: String,
}

/// Closed domain-customization policy pairing fixed protocol profiles with [`CustomDomainLabel`] overrides.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfCustomizationPolicy {
    /// Uses the canonical customization constant declared by a fixed protocol [`KdfDomainProfile`].
    ProtocolDefault,
    /// Supplies an explicit validated [`CustomDomainLabel`] on custom derivation or dual-PRF profiles.
    Custom(CustomDomainLabel),
}

/// Constructor parameters for [`BoundedStreamWidth::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStreamWidthConstructorParams {
    /// Candidate output width in bytes (`MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES`).
    pub byte_length: usize,
}

/// Two-arm return type for [`BoundedStreamWidth::try_new`].
pub type BoundedStreamWidthTryNewReturn = Result<BoundedStreamWidth, KdfDeclarationError>;

/// Validated bounded variable-width KDF output length storing prechecked byte and bit widths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStreamWidth {
    pub(super) byte_length: usize,
    pub(super) bit_length: usize,
}

/// Closed KDF output byte- and bit-width descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfOutputWidthDescriptor {
    /// Fixed `256`-bit (`32`-byte) output width.
    Bits256,
    /// Fixed `384`-bit (`48`-byte) output width.
    Bits384,
    /// Fixed `512`-bit (`64`-byte) output width.
    Bits512,
    /// Validated bounded variable-length output stream width.
    BoundedStream(BoundedStreamWidth),
}

/// Two-arm return type for [`KdfKeyInputFormDescriptor::validate`].
pub type KdfKeyInputFormValidationReturn = Result<KdfKeyInputFormDescriptor, KdfDeclarationError>;

/// Closed bounded input-key slot form descriptor computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfKeyInputFormDescriptor {
    /// Multi-use [`boundary_wrappers::secret_wrapper::SecretWrapper`] key input form.
    MultiUseSecret {
        /// Declared secret form descriptor.
        secret_form: SecretFormDescriptor,
    },
    /// Move-only [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] secret key input form.
    SingleUseSecret {
        /// Declared single-use form descriptor (must carry `SingleUsePayloadKind::Secret`).
        single_use_form: SingleUseFormDescriptor,
    },
    /// Multi-use [`protocol_products::capsule_and_key_forms::EncapsulatedKeyProduct`] key input form.
    MultiUseEncapsulatedKey {
        /// Declared encapsulated-key form descriptor.
        encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    },
    /// Move-only [`protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyProduct`] key input form.
    SingleUseEncapsulatedKey {
        /// Declared encapsulated-key form descriptor.
        encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    },
}

/// Two-arm return type for [`KdfContextFormDescriptor::validate`].
pub type KdfContextFormValidationReturn = Result<KdfContextFormDescriptor, KdfDeclarationError>;

/// Closed bounded derivation-context slot form descriptor computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfContextFormDescriptor {
    /// Bounded unstructured public transcript slice (`0..=MAX_KDF_CONTEXT_BYTES`).
    BoundedPublicTranscript,
    /// Structured deployment and piece-group geometric transcript binding counter layout.
    DeploymentPieceGroup {
        /// Declared deployment-identifier product form.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Declared group-index product form.
        group_index_form: GroupIndexForm,
        /// Declared cipher counter layout.
        counter_layout: CounterLayout,
    },
    /// Structured header-sidecar parameter-set and piece-group transcript binding credential form and wrap suite.
    SidecarParameterSetGroup {
        /// Declared deployment-identifier product form.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Declared parameter-set digest product form.
        parameter_set_digest_form: ParameterSetDigestFormDescriptor,
        /// Declared group-index product form.
        group_index_form: GroupIndexForm,
        /// Declared cipher counter layout.
        counter_layout: CounterLayout,
        /// Declared credential form.
        credential_form: CredentialForm,
        /// Declared sidecar wrapping suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Structured `Alternative D` dual-KEM capsule transcript binding deployment, parameter set, group, and dual capsule form.
    DualKemCapsuleTranscript {
        /// Declared deployment-identifier product form.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Declared parameter-set digest product form.
        parameter_set_digest_form: ParameterSetDigestFormDescriptor,
        /// Declared group-index product form.
        group_index_form: GroupIndexForm,
        /// Declared dual-entitlement capsule form descriptor.
        capsule_form: CapsuleFormDescriptor,
    },
    /// Non-empty pairwise device-pairing or hybrid session transcript.
    PairwiseSessionTranscript,
}

/// Output-to-input slot inheritance descriptor recording one property an output product form inherits from a named input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfOutputSlotInheritance {
    /// Input slot from which the output property is inherited.
    pub source_slot: KdfInputSlot,
    /// Inherited domain property bound onto the output product.
    pub property: KdfInheritedSlotProperty,
}

/// Complete per-stage KDF input-slot form bundle modelling explicit nullable `SecondaryKey` presence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfSlotForms {
    /// Mandatory primary key slot form descriptor.
    pub primary_key: KdfKeyInputFormDescriptor,
    /// Optional secondary key slot form descriptor (`Some` solely on dual-PRF combining).
    pub secondary_key: Option<KdfKeyInputFormDescriptor>,
    /// Mandatory derivation-context slot form descriptor.
    pub derivation_context: KdfContextFormDescriptor,
}

/// Two-arm return type for [`KdfOutputFormDescriptor::validate`].
pub type KdfOutputFormValidationReturn = Result<KdfOutputFormDescriptor, KdfDeclarationError>;

/// Closed bounded KDF output product form descriptor computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfOutputFormDescriptor {
    /// Multi-use [`boundary_wrappers::secret_wrapper::SecretWrapper`] output form (never `DecryptedCredential`).
    MultiUseSecret {
        /// Declared secret form descriptor.
        secret_form: SecretFormDescriptor,
    },
    /// Move-only [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] secret output form (never `Public` or `DecryptedCredential`).
    SingleUseSecret {
        /// Declared secret-backed single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Multi-use [`protocol_products::capsule_and_key_forms::PieceGroupKeyProduct`] output form.
    MultiUsePieceGroupKey {
        /// Declared piece-group key form descriptor.
        piece_group_key_form: PieceGroupKeyFormDescriptor,
    },
    /// Move-only [`protocol_products::capsule_and_key_forms::SingleUsePieceGroupKeyProduct`] output form.
    SingleUsePieceGroupKey {
        /// Declared piece-group key form descriptor.
        piece_group_key_form: PieceGroupKeyFormDescriptor,
    },
    /// Multi-use [`protocol_products::capsule_and_key_forms::EncapsulatedKeyProduct`] output form.
    MultiUseEncapsulatedKey {
        /// Declared encapsulated-key form descriptor.
        encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    },
    /// Move-only [`protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyProduct`] output form.
    SingleUseEncapsulatedKey {
        /// Declared encapsulated-key form descriptor.
        encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    },
}

/// Constructor parameters for [`KdfPlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfPlanParamsConstructorParams {
    /// Selected single-key derivation or dual-PRF combine mode.
    pub operation_mode: KdfOperationMode,
    /// Selected protocol or custom domain profile.
    pub domain_profile: KdfDomainProfile,
    /// Protocol-default or explicit custom customization policy.
    pub customization_policy: KdfCustomizationPolicy,
    /// Requested KDF output byte/bit width descriptor.
    pub output_width: KdfOutputWidthDescriptor,
    /// Target output wrapper or product form descriptor.
    pub target_output_form: KdfOutputFormDescriptor,
}

/// Two-arm return type for [`KdfPlanParams::try_new`].
pub type KdfPlanParamsTryNewReturn = Result<KdfPlanParams, KdfDeclarationError>;

/// Validated pre-fold KDF stage plan parameters aligning mode, domain profile, customization policy, output width, and target output form.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-PLAN-PARAMS-VALID
/// // Contract: aligned operation_mode, domain_profile, customization_policy, output_width, and target_output_form construct KdfPlanParams with canonical customization resolution.
/// // Arrange: KdfPlanParamsConstructorParams for PublisherPieceGroupKey with ProtocolDefault, Bits256, and 32-byte MultiUsePieceGroupKey.
/// // Act: call KdfPlanParams::try_new.
/// // Assert: returns Ok(KdfPlanParams) exposing PIECE_GROUP_KEY_CUSTOMIZATION and 32-byte width.
/// use kdf_port::declaration::{
///     KDF_OUTPUT_256_BYTES, KdfCustomizationPolicy, KdfDeclarationError, KdfDomainProfile,
///     KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
///     KdfPlanParamsConstructorParams, PIECE_GROUP_KEY_CUSTOMIZATION,
/// };
/// use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
///
/// // Arrange
/// let params = KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits256,
///     target_output_form: KdfOutputFormDescriptor::MultiUsePieceGroupKey {
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     },
/// };
///
/// // Act
/// let plan = KdfPlanParams::try_new(params)?;
///
/// // Assert
/// assert_eq!(plan.effective_customization_label(), PIECE_GROUP_KEY_CUSTOMIZATION);
/// assert_eq!(plan.output_width().byte_length(), KDF_OUTPUT_256_BYTES);
/// Ok::<(), KdfDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfPlanParams {
    pub(super) operation_mode: KdfOperationMode,
    pub(super) domain_profile: KdfDomainProfile,
    pub(super) customization_policy: KdfCustomizationPolicy,
    pub(super) output_width: KdfOutputWidthDescriptor,
    pub(super) target_output_form: KdfOutputFormDescriptor,
}

/// Constructor parameters for [`KdfMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfMemberDeclarationConstructorParams {
    /// Owning closed `kdf-port` member identifier.
    pub member: KdfIdentifier,
    /// Non-empty set of operation modes accepted by this member.
    pub accepted_operation_modes: BTreeSet<KdfOperationMode>,
    /// Non-empty set of domain profiles accepted by this member.
    pub accepted_domain_profiles: BTreeSet<KdfDomainProfile>,
    /// Non-empty set of primary-key input kinds accepted by this member.
    pub accepted_primary_key_kinds: BTreeSet<KdfKeyInputKind>,
    /// Set of secondary-key input kinds accepted by this member (non-empty iff `DualPrfCombine` is accepted).
    pub accepted_secondary_key_kinds: BTreeSet<KdfKeyInputKind>,
    /// Non-empty set of derivation-context kinds accepted by this member.
    pub accepted_context_kinds: BTreeSet<KdfContextKind>,
    /// Non-empty set of cross-slot relations enforced for this member.
    pub required_cross_slot_relations: BTreeSet<KdfCrossSlotRelation>,
    /// Inclusive minimum key byte length accepted by this member.
    pub min_key_bytes: usize,
    /// Inclusive maximum key byte length accepted by this member.
    pub max_key_bytes: usize,
    /// Inclusive minimum customization byte length accepted by this member.
    pub min_customization_bytes: usize,
    /// Inclusive maximum customization byte length accepted by this member.
    pub max_customization_bytes: usize,
    /// Inclusive maximum context byte length accepted by this member.
    pub max_context_bytes: usize,
    /// Inclusive minimum output byte length emitted by this member.
    pub min_output_bytes: usize,
    /// Inclusive maximum output byte length emitted by this member.
    pub max_output_bytes: usize,
    /// Declared irreversible-effect finality mode (must be `NoIrreversibleEffect`).
    pub finality: KdfFinalityDeclaration,
    /// Declared crash-repetition behavior (must be `StatelessDeterministic`).
    pub crash_repetition: KdfCrashRepetition,
    /// Whether runtime pre-effect `ValueRefusal` can occur after plan admission (must be `true`).
    pub can_raise_post_admission_refusal: bool,
    /// Whether a refusal can ever follow an irreversible effect (must be `false`).
    pub post_effect_refusal_possible: bool,
}

/// Two-arm return type for [`KdfMemberDeclaration::try_new`] and [`KdfIdentifier::canonical_declaration`].
pub type KdfMemberDeclarationTryNewReturn = Result<KdfMemberDeclaration, KdfDeclarationError>;

/// Validated pre-fold static member capability declaration for `kdf-port` with zero inner family selections and zero process-boundary effects.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-MEMBER-DECLARATION-VALID-AND-CANONICAL
/// // Contract: KdfIdentifier::canonical_declaration constructs pure stateless KdfMemberDeclaration sets for Kmac256 and classical Blake3Keyed.
/// // Arrange: KdfIdentifier::Kmac256 and KdfIdentifier::Blake3Keyed.
/// // Act: construct canonical declarations via KdfIdentifier::canonical_declaration.
/// // Assert: Kmac256 accepts DualPrfCombine with non-empty secondary-key kinds and NoIrreversibleEffect finality, while Blake3Keyed excludes DualPrfCombine, leaves secondary-key kinds empty, excludes KemEncapsulatedKey, and declares StatelessDeterministic crash repetition.
/// use kdf_port::declaration::{
///     KdfCrashRepetition, KdfDeclarationError, KdfDomainProfile, KdfFinalityDeclaration,
///     KdfIdentifier, KdfOperationMode,
/// };
///
/// // Arrange
/// let kmac_id = KdfIdentifier::Kmac256;
/// let blake3_id = KdfIdentifier::Blake3Keyed;
///
/// // Act
/// let kmac_decl = kmac_id.canonical_declaration()?;
/// let blake3_decl = blake3_id.canonical_declaration()?;
///
/// // Assert
/// assert!(kmac_decl.accepted_operation_modes().contains(&KdfOperationMode::DualPrfCombine));
/// assert!(!kmac_decl.accepted_secondary_key_kinds().is_empty());
/// assert!(!blake3_decl.accepted_operation_modes().contains(&KdfOperationMode::DualPrfCombine));
/// assert!(blake3_decl.accepted_secondary_key_kinds().is_empty());
/// assert!(!blake3_decl.accepted_domain_profiles().contains(&KdfDomainProfile::KemEncapsulatedKey));
/// assert_eq!(kmac_decl.finality(), KdfFinalityDeclaration::NoIrreversibleEffect);
/// assert_eq!(blake3_decl.crash_repetition(), KdfCrashRepetition::StatelessDeterministic);
/// Ok::<(), KdfDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfMemberDeclaration {
    pub(super) member: KdfIdentifier,
    pub(super) accepted_operation_modes: BTreeSet<KdfOperationMode>,
    pub(super) accepted_domain_profiles: BTreeSet<KdfDomainProfile>,
    pub(super) accepted_primary_key_kinds: BTreeSet<KdfKeyInputKind>,
    pub(super) accepted_secondary_key_kinds: BTreeSet<KdfKeyInputKind>,
    pub(super) accepted_context_kinds: BTreeSet<KdfContextKind>,
    pub(super) required_cross_slot_relations: BTreeSet<KdfCrossSlotRelation>,
    pub(super) min_key_bytes: usize,
    pub(super) max_key_bytes: usize,
    pub(super) min_customization_bytes: usize,
    pub(super) max_customization_bytes: usize,
    pub(super) max_context_bytes: usize,
    pub(super) min_output_bytes: usize,
    pub(super) max_output_bytes: usize,
    pub(super) finality: KdfFinalityDeclaration,
    pub(super) crash_repetition: KdfCrashRepetition,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) post_effect_refusal_possible: bool,
}

/// Canonical accepted operation modes for [`KdfIdentifier::Kmac256`] in strictly ascending `Ord` and `wire_code` order.
pub const KMAC256_ACCEPTED_OPERATION_MODES: &[KdfOperationMode] = &[
    KdfOperationMode::DomainSeparatedDerivation,
    KdfOperationMode::DualPrfCombine,
];

/// Canonical accepted operation modes for [`KdfIdentifier::Blake3Keyed`] in strictly ascending `Ord` and `wire_code` order.
pub const BLAKE3_KEYED_ACCEPTED_OPERATION_MODES: &[KdfOperationMode] =
    &[KdfOperationMode::DomainSeparatedDerivation];

/// Canonical accepted domain profiles for [`KdfIdentifier::Kmac256`] in strictly ascending `Ord` and `wire_code` order.
pub const KMAC256_ACCEPTED_DOMAIN_PROFILES: &[KdfDomainProfile] = &[
    KdfDomainProfile::PublisherRoot,
    KdfDomainProfile::AssetSeed,
    KdfDomainProfile::ParameterSetIssuanceSeed,
    KdfDomainProfile::ParameterSetPublicCoins,
    KdfDomainProfile::PieceGroupCapsuleCoins,
    KdfDomainProfile::PublisherPieceGroupKey,
    KdfDomainProfile::KemEncapsulatedKey,
    KdfDomainProfile::AlternativeDDualKem,
    KdfDomainProfile::SidecarWrappingMask,
    KdfDomainProfile::PlaintextRootVerificationKey,
    KdfDomainProfile::HolderCustodySubkey,
    KdfDomainProfile::PairingKemHedgeSeed,
    KdfDomainProfile::Q17gHybridKem,
    KdfDomainProfile::Q17gEnvelopeWrapKey,
    KdfDomainProfile::EnvelopeStreamMask,
    KdfDomainProfile::CustomDerivationLabel,
    KdfDomainProfile::CustomDualPrfLabel,
];

/// Canonical accepted domain profiles for classical [`KdfIdentifier::Blake3Keyed`] in strictly ascending `Ord` and `wire_code` order.
pub const BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES: &[KdfDomainProfile] = &[
    KdfDomainProfile::PublisherRoot,
    KdfDomainProfile::AssetSeed,
    KdfDomainProfile::ParameterSetIssuanceSeed,
    KdfDomainProfile::ParameterSetPublicCoins,
    KdfDomainProfile::PieceGroupCapsuleCoins,
    KdfDomainProfile::PublisherPieceGroupKey,
    KdfDomainProfile::SidecarWrappingMask,
    KdfDomainProfile::PlaintextRootVerificationKey,
    KdfDomainProfile::CustomDerivationLabel,
];

/// Canonical accepted key-input kinds across primary and dual-PRF secondary key slots in strictly ascending `Ord` and `wire_code` order.
pub const ALL_KEY_INPUT_KINDS: &[KdfKeyInputKind] = &[
    KdfKeyInputKind::MultiUseSecret,
    KdfKeyInputKind::SingleUseSecret,
    KdfKeyInputKind::MultiUseEncapsulatedKey,
    KdfKeyInputKind::SingleUseEncapsulatedKey,
];

/// Canonical accepted derivation-context kinds for [`KdfIdentifier::Kmac256`] in strictly ascending `Ord` and `wire_code` order.
pub const KMAC256_ACCEPTED_CONTEXT_KINDS: &[KdfContextKind] = &[
    KdfContextKind::BoundedPublicTranscript,
    KdfContextKind::DeploymentPieceGroup,
    KdfContextKind::SidecarParameterSetGroup,
    KdfContextKind::DualKemCapsuleTranscript,
    KdfContextKind::PairwiseSessionTranscript,
];

/// Canonical accepted derivation-context kinds for classical [`KdfIdentifier::Blake3Keyed`] in strictly ascending `Ord` and `wire_code` order.
pub const BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS: &[KdfContextKind] = &[
    KdfContextKind::BoundedPublicTranscript,
    KdfContextKind::DeploymentPieceGroup,
    KdfContextKind::SidecarParameterSetGroup,
];

/// Canonical required cross-slot relations for [`KdfIdentifier::Kmac256`] in strictly ascending `Ord` and `wire_code` order.
pub const KMAC256_CROSS_SLOT_RELATIONS: &[KdfCrossSlotRelation] = &[
    KdfCrossSlotRelation::DualKemLatticeAndBls12_381Halves,
    KdfCrossSlotRelation::Q17gHybridMlKem1024AndP384Halves,
    KdfCrossSlotRelation::PieceGroupDeploymentAndLayoutBinding,
    KdfCrossSlotRelation::SidecarWrapSuiteAndCredentialAgreement,
    KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm,
];

/// Canonical required cross-slot relations for classical [`KdfIdentifier::Blake3Keyed`] in strictly ascending `Ord` and `wire_code` order.
pub const BLAKE3_KEYED_CROSS_SLOT_RELATIONS: &[KdfCrossSlotRelation] = &[
    KdfCrossSlotRelation::PieceGroupDeploymentAndLayoutBinding,
    KdfCrossSlotRelation::SidecarWrapSuiteAndCredentialAgreement,
    KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
];
