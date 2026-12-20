//! Public execution-context, slot-form, boundary input/output envelope, plan-parameter, and member-declaration types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseWrapper,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
    PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierInputSlot,
    ArtifactVerifierSideEffectDeclaration, DowngradeComparisonPolicy, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundleFormDescriptor, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_error::ArtifactVerifierDeclarationError;
use super::interface_products::{
    ArtifactProvenanceBundle, ArtifactReleaseVersion, SignedArtifactBundle, SignerKeyTrustRule,
    TrustedSignerKeyId, VerifiedArtifactAttestation,
};

/// Constructor parameters for [`ArtifactVerifierExecutionContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierExecutionContextConstructorParams {
    /// Stage idempotency key narrowed to a non-`SagaRun` execution scope.
    pub idempotency_key: StageIdempotencyKey,
    /// Deterministic `InputFingerprint` over the verification input envelope.
    pub input_fingerprint: InputFingerprint,
}

/// Infallible constructor parameters for [`ArtifactVerifierExecutionContext::from_execution_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedArtifactExecutionContextParams {
    /// Already narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`].
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Deterministic `InputFingerprint` over the verification input envelope.
    pub input_fingerprint: InputFingerprint,
}

/// Two-arm constructor return type for [`ArtifactVerifierExecutionContext::try_new`].
pub type ArtifactVerifierExecutionContextReturn =
    Result<ArtifactVerifierExecutionContext, ArtifactVerifierDeclarationError>;

/// Stage-scoped execution context pairing a narrowed [`ExecutionStageIdempotencyKey`] with an [`InputFingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierExecutionContext {
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
}

/// Closed bundle of form descriptors across all required and optional slots of [`ArtifactVerifierInput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierInputForms {
    /// Signed-artifact bundle form descriptor.
    pub bundle_form: SignedArtifactBundleFormDescriptor,
    /// Provenance-bundle form descriptor.
    pub provenance_form: ArtifactProvenanceFormDescriptor,
    /// Compatibility-suite identifier form descriptor.
    pub compatibility_suite_form: CompatibilitySuiteIdFormDescriptor,
    /// Signer handshake key-commitment form descriptor.
    pub signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Optional post-quantum rotation-anchor form descriptor.
    pub rotation_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional single-use authorization-ticket form descriptor.
    pub single_use_ticket_form: Option<SingleUseFormDescriptor>,
}

/// Canonical slot-inheritance mapping recording which input slots supply each verified-attestation field group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedAttestationSlotInheritance {
    /// Input slot supplying artifact geometry, version, and `SHA-512` digest (`SignedBundle`).
    pub bundle_geometry_and_digest_slot: ArtifactVerifierInputSlot,
    /// Input slot supplying signing timestamp and provenance sequence (`ProvenanceBundle`).
    pub provenance_timestamp_slot: ArtifactVerifierInputSlot,
    /// Input slot supplying signer scheme and key commitment (`SignerKeyCommitment`).
    pub signer_commitment_slot: ArtifactVerifierInputSlot,
    /// Input slot supplying compatibility-suite digest (`CompatibilitySuite`).
    pub compatibility_suite_slot: ArtifactVerifierInputSlot,
}

/// Output-form descriptor bundle pairing the emitted attestation form with [`VerifiedAttestationSlotInheritance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierOutputForms {
    /// Emitted verified-attestation form descriptor.
    pub attestation_form: VerifiedArtifactAttestationFormDescriptor,
    /// Canonical slot-inheritance mapping from input slots to output attestation properties.
    pub inheritance: VerifiedAttestationSlotInheritance,
}

/// Parameters consumed by [`ArtifactVerifierInput::compute_input_fingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ArtifactInputFingerprintParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating per-slot `KMAC256` computation.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm return type for [`ArtifactVerifierInput::compute_input_fingerprint`].
pub type ArtifactInputFingerprintReturn =
    Result<InputFingerprint, ArtifactVerifierDeclarationError>;

/// Move-only family boundary input envelope carrying signed bundle, provenance, compatibility suite, signer commitment, and optional rotation anchor and single-use ticket.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ArtifactVerifierInput {
    /// Required signed-artifact bundle product.
    pub signed_bundle: SignedArtifactBundle,
    /// Required provenance-bundle product.
    pub provenance_bundle: ArtifactProvenanceBundle,
    /// Required compatibility-suite identifier product.
    pub compatibility_suite: CompatibilitySuiteId,
    /// Required signer handshake key-commitment product.
    pub signer_key_commitment: HandshakeKeyCommitment,
    /// Optional post-quantum `ML-DSA-87` rotation-anchor product.
    pub rotation_anchor: Option<PqKeyCommitment>,
    /// Optional move-only single-use authorization ticket.
    pub single_use_ticket: Option<SingleUseWrapper>,
}

/// Family boundary output envelope carrying the verified pre-execution attestation and optional single-use commit receipt.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierOutput {
    /// Verified pre-execution artifact attestation.
    pub verified_attestation: VerifiedArtifactAttestation,
    /// Commit receipt emitted when an optional single-use ticket was consumed.
    pub single_use_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Constructor parameters for [`ArtifactVerifierPlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierPlanParamsConstructorParams {
    /// Target host operating system.
    pub target_os: ArtifactTargetOs,
    /// Target host CPU architecture.
    pub target_arch: ArtifactTargetArchitecture,
    /// Expected native artifact role.
    pub expected_artifact_role: NativeArtifactRole,
    /// Required update channel.
    pub required_update_channel: ArtifactUpdateChannel,
    /// Optional installed baseline release-version floor (`Some` required for `RequireStrictUpgrade`).
    pub installed_version_floor: Option<ArtifactReleaseVersion>,
    /// Release-version downgrade comparison policy.
    pub downgrade_policy: DowngradeComparisonPolicy,
    /// Policy governing the optional post-quantum rotation-anchor slot.
    pub rotation_anchor_policy: RotationAnchorRequirement,
    /// Policy governing the optional single-use authorization-ticket slot.
    pub single_use_ticket_policy: SingleUseTicketRequirement,
    /// Deterministic ordered trust store mapping signer keys to validated lifecycle rules (`1..=MAX_TRUSTED_SIGNER_KEYS`, not all `Revoked`).
    pub trusted_signers: BTreeMap<TrustedSignerKeyId, SignerKeyTrustRule>,
    /// Stage pre-parse artifact ceiling (`MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES`).
    pub max_artifact_bytes: u64,
    /// Stage pre-parse signature-bundle ceiling (`MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`).
    pub max_signature_bundle_bytes: usize,
    /// Stage pre-parse provenance-payload ceiling (`MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`).
    pub max_provenance_payload_bytes: usize,
}

/// Two-arm constructor return type for [`ArtifactVerifierPlanParams::try_new`].
pub type ArtifactVerifierPlanParamsReturn =
    Result<ArtifactVerifierPlanParams, ArtifactVerifierDeclarationError>;

/// Validated concrete-independent stage plan parameters computable during the pre-run fold (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierPlanParams {
    pub(super) target_os: ArtifactTargetOs,
    pub(super) target_arch: ArtifactTargetArchitecture,
    pub(super) expected_artifact_role: NativeArtifactRole,
    pub(super) required_update_channel: ArtifactUpdateChannel,
    pub(super) installed_version_floor: Option<ArtifactReleaseVersion>,
    pub(super) downgrade_policy: DowngradeComparisonPolicy,
    pub(super) rotation_anchor_policy: RotationAnchorRequirement,
    pub(super) single_use_ticket_policy: SingleUseTicketRequirement,
    pub(super) trusted_signers: BTreeMap<TrustedSignerKeyId, SignerKeyTrustRule>,
    pub(super) max_artifact_bytes: u64,
    pub(super) max_signature_bundle_bytes: usize,
    pub(super) max_provenance_payload_bytes: usize,
}

/// Constructor parameters for [`ArtifactVerifierDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConstructorParams {
    /// Closed member identifier owning this declaration.
    pub identifier: ArtifactVerifierIdentifier,
    /// Non-empty set of signed-artifact bundle forms accepted by `identifier`.
    pub accepted_bundle_forms: BTreeSet<SignedArtifactBundleFormDescriptor>,
    /// Non-empty set of provenance forms whose compatible bundle forms are accepted.
    pub accepted_provenance_forms: BTreeSet<ArtifactProvenanceFormDescriptor>,
    /// Non-empty set of host target OS values admitted by `identifier`.
    pub accepted_target_oses: BTreeSet<ArtifactTargetOs>,
    /// Non-empty set of host target CPU architectures accepted by `identifier`.
    pub accepted_target_architectures: BTreeSet<ArtifactTargetArchitecture>,
    /// Non-empty set of native artifact roles accepted by `identifier`.
    pub accepted_artifact_roles: BTreeSet<NativeArtifactRole>,
    /// Non-empty set of update channels accepted by `identifier`.
    pub accepted_update_channels: BTreeSet<ArtifactUpdateChannel>,
    /// Non-empty set of compatibility-suite form descriptors accepted by `identifier`.
    pub accepted_compatibility_suite_forms: BTreeSet<CompatibilitySuiteIdFormDescriptor>,
    /// Non-empty set of signer key-commitment form descriptors accepted by `identifier`.
    pub accepted_signer_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    /// Set of optional post-quantum rotation-anchor form descriptors accepted by `identifier`.
    pub accepted_rotation_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    /// Set of optional single-use payload kinds accepted by `identifier`.
    pub accepted_single_use_payload_kinds: BTreeSet<SingleUsePayloadKind>,
    /// Non-empty set of verified-attestation form descriptors emitted by `identifier`.
    pub emitted_attestation_forms: BTreeSet<VerifiedArtifactAttestationFormDescriptor>,
    /// Canonical output slot-inheritance mapping.
    pub output_inheritance: VerifiedAttestationSlotInheritance,
    /// Non-empty set of required cross-slot relations enforced by `identifier`.
    pub required_cross_slot_relations: BTreeSet<ArtifactVerifierCrossSlotRelation>,
    /// Leaf inner-family selection policy.
    pub inner_selection_policy: ArtifactVerifierInnerSelectionPolicy,
    /// Pre-execution non-irreversible side-effect profile.
    pub side_effect_declaration: ArtifactVerifierSideEffectDeclaration,
}

/// Parameter struct for [`ArtifactVerifierDeclaration::from_profile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalMemberDeclarationParams {
    /// Closed verifier member identifier whose canonical declaration is constructed.
    pub identifier: ArtifactVerifierIdentifier,
}

/// Two-arm constructor return type for [`ArtifactVerifierDeclaration::try_new`].
pub type ArtifactVerifierDeclarationReturn =
    Result<ArtifactVerifierDeclaration, ArtifactVerifierDeclarationError>;

/// Validated static member declaration consumed by pre-run fold acceptance (`SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04, IC-02, XA-08, S30, BRANCH-DECLARATION-VALID-AND-CANONICAL-PROFILE
/// // Contract: ArtifactVerifierDeclaration::from_profile builds a canonical coherent member declaration with zero runtime failures.
/// // Arrange: CanonicalMemberDeclarationParams for ArtifactVerifierIdentifier::AppleNotarization.
/// // Act: construct declaration via ArtifactVerifierDeclaration::from_profile and inspect accepted OS and bundle forms.
/// // Assert: accepted_target_oses contains Macos alone and accepted_bundle_forms contains AppleNotarizedTicket alone.
/// use std::collections::BTreeSet;
/// use artifact_verifier_port::declaration::{
///     ArtifactTargetOs, ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
///     CanonicalMemberDeclarationParams, SignedArtifactBundleFormDescriptor,
/// };
///
/// // Arrange
/// let params = CanonicalMemberDeclarationParams {
///     identifier: ArtifactVerifierIdentifier::AppleNotarization,
/// };
///
/// // Act
/// let declaration = ArtifactVerifierDeclaration::from_profile(params);
///
/// // Assert
/// assert_eq!(declaration.identifier(), ArtifactVerifierIdentifier::AppleNotarization);
/// assert_eq!(
///     declaration.accepted_target_oses(),
///     &BTreeSet::from([ArtifactTargetOs::Macos])
/// );
/// assert_eq!(
///     declaration.accepted_bundle_forms(),
///     &BTreeSet::from([SignedArtifactBundleFormDescriptor::AppleNotarizedTicket])
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierDeclaration {
    pub(super) identifier: ArtifactVerifierIdentifier,
    pub(super) accepted_bundle_forms: BTreeSet<SignedArtifactBundleFormDescriptor>,
    pub(super) accepted_provenance_forms: BTreeSet<ArtifactProvenanceFormDescriptor>,
    pub(super) accepted_target_oses: BTreeSet<ArtifactTargetOs>,
    pub(super) accepted_target_architectures: BTreeSet<ArtifactTargetArchitecture>,
    pub(super) accepted_artifact_roles: BTreeSet<NativeArtifactRole>,
    pub(super) accepted_update_channels: BTreeSet<ArtifactUpdateChannel>,
    pub(super) accepted_compatibility_suite_forms: BTreeSet<CompatibilitySuiteIdFormDescriptor>,
    pub(super) accepted_signer_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    pub(super) accepted_rotation_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    pub(super) accepted_single_use_payload_kinds: BTreeSet<SingleUsePayloadKind>,
    pub(super) emitted_attestation_forms: BTreeSet<VerifiedArtifactAttestationFormDescriptor>,
    pub(super) output_inheritance: VerifiedAttestationSlotInheritance,
    pub(super) required_cross_slot_relations: BTreeSet<ArtifactVerifierCrossSlotRelation>,
    pub(super) inner_selection_policy: ArtifactVerifierInnerSelectionPolicy,
    pub(super) side_effect_declaration: ArtifactVerifierSideEffectDeclaration,
}
