//! Public constants, closed domain/encoding/member/platform/policy/slot/declaration identifiers, closed bounded form descriptors, and admission return aliases for [`super`].

#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use super::interface_error::ArtifactVerifierDeclarationError;
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    ArtifactProvenanceBundle, SignedArtifactBundle, VerifiedArtifactAttestation,
};

/// Minimum admitted candidate native executable, installer, or atomic update payload length in bytes (`1`, `SI-04`).
pub const MIN_VERIFIED_ARTIFACT_BYTES: u64 = 1;

/// Maximum admitted candidate native executable, installer, or atomic update payload length in bytes (`536_870_912`, 512 MiB, `SI-04`).
pub const MAX_VERIFIED_ARTIFACT_BYTES: u64 = 536_870_912;

/// Minimum admitted raw signature-bundle payload length in bytes (`1`, `SI-04`).
pub const MIN_SIGNATURE_BUNDLE_BYTES: usize = 1;

/// Maximum admitted raw signature-bundle payload length in bytes (`16_384`, 16 KiB, `SI-04`, `S30`).
pub const MAX_SIGNATURE_BUNDLE_BYTES: usize = 16_384;

/// Minimum admitted raw provenance-receipt payload length in bytes (`1`, `SI-04`).
pub const MIN_PROVENANCE_PAYLOAD_BYTES: usize = 1;

/// Maximum admitted raw provenance-receipt payload length in bytes (`16_384`, 16 KiB, `SI-04`, `S30`).
pub const MAX_PROVENANCE_PAYLOAD_BYTES: usize = 16_384;

/// Maximum number of trusted, rotated, or revoked signer key rules admitted in [`super::ArtifactVerifierPlanParams`] (`64`, `XA-08`).
pub const MAX_TRUSTED_SIGNER_KEYS: usize = 64;

/// Fixed canonical big-endian header byte length of a versioned [`super::SignedArtifactBundle`] frame (`167`).
pub const SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES: usize = 167;

/// Minimum canonical encoded byte length of a versioned [`super::SignedArtifactBundle`] frame (`168`, `167 + 1`).
pub const MIN_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES: usize = 168;

/// Maximum canonical encoded byte length of a versioned [`super::SignedArtifactBundle`] frame (`16_551`, `167 + 16_384`).
pub const MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES: usize = 16_551;

/// Fixed canonical big-endian header byte length of a versioned [`super::ArtifactProvenanceBundle`] frame (`149`).
pub const ARTIFACT_PROVENANCE_HEADER_BYTES: usize = 149;

/// Minimum canonical encoded byte length of a versioned [`super::ArtifactProvenanceBundle`] frame (`150`, `149 + 1`).
pub const MIN_ARTIFACT_PROVENANCE_ENCODED_BYTES: usize = 150;

/// Maximum canonical encoded byte length of a versioned [`super::ArtifactProvenanceBundle`] frame (`16_533`, `149 + 16_384`).
pub const MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES: usize = 16_533;

/// Exact canonical fixed-width encoded byte length of a versioned [`super::VerifiedArtifactAttestation`] frame (`237`).
pub const VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES: usize = 237;

/// Fixed injective slot-descriptor wire-code header length framed in [`super::ArtifactVerifierInput::compute_input_fingerprint`] (`8`).
pub const INPUT_SLOT_PRESENCE_HEADER_BYTES: usize = 8;

/// `NIST SP 800-185` `KMAC256` customization string `S` for `<Product>::keyed_digest` over [`super`]'s owned products.
pub const ARTIFACT_VERIFIER_PRODUCT_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.artifact-verifier.product.v1";

/// `NIST SP 800-185` `KMAC256` customization string `S` for single-use authorization ticket fingerprinting in [`super::ArtifactVerifierInput::compute_input_fingerprint`].
pub const ARTIFACT_VERIFIER_SINGLE_USE_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.artifact-verifier.ticket.v1";

/// `NIST SP 800-185` `KMAC256` customization string `S` for composite input-fingerprint folding in [`super::ArtifactVerifierInput::compute_input_fingerprint`].
pub const ARTIFACT_VERIFIER_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.artifact-verifier.input-fingerprint.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, ArtifactVerifierDeclarationError>;
pub(super) type InternalTranscriptDimensionsReturn =
    Result<CheckedTranscriptDimensions, ArtifactVerifierDeclarationError>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalBytesReturn = Result<Vec<u8>, ArtifactVerifierDeclarationError>;

/// Named `proptest` boxed strategy type for [`SignedArtifactBundle`].
#[cfg(any(test, feature = "test-support"))]
pub type SignedArtifactBundleStrategy = BoxedStrategy<SignedArtifactBundle>;

/// Named `proptest` boxed strategy type for [`ArtifactProvenanceBundle`].
#[cfg(any(test, feature = "test-support"))]
pub type ArtifactProvenanceBundleStrategy = BoxedStrategy<ArtifactProvenanceBundle>;

/// Named `proptest` boxed strategy type for [`VerifiedArtifactAttestation`].
#[cfg(any(test, feature = "test-support"))]
pub type VerifiedArtifactAttestationStrategy = BoxedStrategy<VerifiedArtifactAttestation>;

/// Closed identifier naming every closed identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierDomain {
    /// Domain of [`ArtifactVerifierDomain`] (`1`).
    Domain,
    /// Domain of [`ArtifactVerifierEncodingVersion`] (`2`).
    EncodingVersion,
    /// Domain of [`ArtifactVerifierIdentifier`] (`3`).
    MemberIdentifier,
    /// Domain of [`ArtifactTargetOs`] (`4`).
    TargetOs,
    /// Domain of [`ArtifactTargetArchitecture`] (`5`).
    TargetArchitecture,
    /// Domain of [`NativeArtifactRole`] (`6`).
    ArtifactRole,
    /// Domain of [`ArtifactUpdateChannel`] (`7`).
    UpdateChannel,
    /// Domain of [`SigningKeyLifecycleState`] (`8`).
    SigningKeyLifecycle,
    /// Domain of [`SignerTimestampDecision`] (`9`).
    TimestampDecision,
    /// Domain of [`DowngradeComparisonPolicy`] (`10`).
    DowngradePolicy,
    /// Domain of [`RotationAnchorRequirement`] (`11`).
    RotationAnchorPolicy,
    /// Domain of [`SingleUseTicketRequirement`] (`12`).
    SingleUseTicketPolicy,
    /// Domain of [`ArtifactVerifierInputSlot`] (`13`).
    InputSlot,
    /// Domain of [`ArtifactVerifierRequiredSlotSet`] (`14`).
    RequiredSlotSet,
    /// Domain of [`ArtifactVerifierCrossSlotRelation`] (`15`).
    CrossSlotRelation,
    /// Domain of [`ArtifactVerifierCrashRepetition`] (`16`).
    CrashRepetition,
    /// Domain of [`ArtifactVerifierSideEffectDeclaration`] (`17`).
    SideEffectProfile,
    /// Domain of [`ArtifactVerifierInnerSelectionPolicy`] (`18`).
    InnerSelectionPolicy,
    /// Domain of [`SignedArtifactBundleFormDescriptor`] (`19`).
    SignedBundleForm,
    /// Domain of [`ArtifactProvenanceFormDescriptor`] (`20`).
    ProvenanceForm,
    /// Domain of [`VerifiedArtifactAttestationFormDescriptor`] (`21`).
    VerifiedAttestationForm,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierDomain`].
pub type ArtifactVerifierDomainAdmissionReturn =
    Result<ArtifactVerifierDomain, ArtifactVerifierDeclarationError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every product wrapper owned by [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierEncodingVersion {
    /// Initial `1`-byte versioned big-endian canonical encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierEncodingVersion`].
pub type ArtifactVerifierEncodingVersionAdmissionReturn =
    Result<ArtifactVerifierEncodingVersion, ArtifactVerifierDeclarationError>;

/// Closed member identifier for the `artifact-verifier-port` family (`IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: IC-02, XA-08, S30, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-VERIFIER-OS-MATRIX-ADMITTED, BRANCH-VERIFIER-OS-MATRIX-REFUSED
/// // Contract: ArtifactVerifierIdentifier round-trips canonical names and enforces platform-verifier OS compatibility fail-closed.
/// // Arrange: canonical spelling "authenticode" paired with Windows and Linux target OS values.
/// // Act: admit via try_from_name and evaluate admits_target_os on Windows and Linux.
/// // Assert: admits Authenticode, returns true for Windows, and returns false for Linux.
/// use artifact_verifier_port::declaration::{
///     ArtifactTargetOs, ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier,
/// };
///
/// // Arrange
/// let admitted = ArtifactVerifierIdentifier::try_from_name("authenticode")?;
///
/// // Act
/// let windows_ok = admitted.admits_target_os(ArtifactTargetOs::Windows);
/// let linux_ok = admitted.admits_target_os(ArtifactTargetOs::Linux);
///
/// // Assert
/// assert_eq!(admitted, ArtifactVerifierIdentifier::Authenticode);
/// assert_eq!(admitted.name(), "authenticode");
/// assert!(windows_ok);
/// assert!(!linux_ok);
/// # Ok::<(), ArtifactVerifierDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierIdentifier {
    /// Cross-OS Sigstore `cosign` certificate and Rekor transparency-log verifier (`"sigstore"`, `1`).
    Sigstore,
    /// Windows Microsoft Authenticode PKCS#7 signature verifier (`"authenticode"`, `2`).
    Authenticode,
    /// macOS Apple Developer ID notarization ticket verifier (`"apple_notarization"`, `3`).
    AppleNotarization,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierIdentifier`].
pub type ArtifactVerifierIdentifierAdmissionReturn =
    Result<ArtifactVerifierIdentifier, ArtifactVerifierDeclarationError>;

/// Closed supported host operating-system identifier (`IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactTargetOs {
    /// Linux host target (`"linux"`, `1`).
    Linux,
    /// macOS host target (`"macos"`, `2`).
    Macos,
    /// Windows host target (`"windows"`, `3`).
    Windows,
}

/// Two-arm boundary admission return type for [`ArtifactTargetOs`].
pub type ArtifactTargetOsAdmissionReturn =
    Result<ArtifactTargetOs, ArtifactVerifierDeclarationError>;

/// Closed supported host CPU architecture identifier (`IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactTargetArchitecture {
    /// 64-bit x86 architecture (`"x86_64"`, `1`).
    X86_64,
    /// 64-bit ARM architecture (`"aarch64"`, `2`).
    Aarch64,
}

/// Two-arm boundary admission return type for [`ArtifactTargetArchitecture`].
pub type ArtifactTargetArchitectureAdmissionReturn =
    Result<ArtifactTargetArchitecture, ArtifactVerifierDeclarationError>;

/// Closed native executable, installer, or atomic update artifact role (`IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NativeArtifactRole {
    /// Standalone native executable binary (`"standalone_executable"`, `1`).
    StandaloneExecutable,
    /// Native system installer package (`"system_installer"`, `2`).
    SystemInstaller,
    /// Signed atomic updater archive (`"atomic_update_package"`, `3`).
    AtomicUpdatePackage,
}

/// Two-arm boundary admission return type for [`NativeArtifactRole`].
pub type NativeArtifactRoleAdmissionReturn =
    Result<NativeArtifactRole, ArtifactVerifierDeclarationError>;

/// Closed update-channel identifier supporting live channels and `XA-08` key-rotation rehearsals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactUpdateChannel {
    /// Production stable release channel (`"stable"`, `1`).
    Stable,
    /// Pre-release candidate channel (`"candidate"`, `2`).
    Candidate,
    /// Isolated key-rotation and upgrade rehearsal channel (`"rehearsal"`, `3`).
    Rehearsal,
}

/// Two-arm boundary admission return type for [`ArtifactUpdateChannel`].
pub type ArtifactUpdateChannelAdmissionReturn =
    Result<ArtifactUpdateChannel, ArtifactVerifierDeclarationError>;

/// Closed signing-key lifecycle state distinguishing live, rotated historical, and unconditionally revoked keys (`XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigningKeyLifecycleState {
    /// Active signing key authorized for current and future artifacts (`"active"`, `1`).
    Active,
    /// Rotated historical signing key valid only for artifacts signed prior to retirement (`"retired_historical"`, `2`).
    RetiredHistorical,
    /// Unconditionally revoked signing key refused fail-closed (`"revoked"`, `3`).
    Revoked,
}

/// Two-arm boundary admission return type for [`SigningKeyLifecycleState`].
pub type SigningKeyLifecycleStateAdmissionReturn =
    Result<SigningKeyLifecycleState, ArtifactVerifierDeclarationError>;

/// Closed classification of signing-timestamp evaluation against a [`super::SignerKeyTrustRule`] (`XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignerTimestampDecision {
    /// Signature timestamp lies within an active key's validity window (`"active_window_admitted"`, `1`).
    ActiveWindowAdmitted,
    /// Signature timestamp lies within a retired key's historical validity window (`"historical_window_admitted"`, `2`).
    HistoricalWindowAdmitted,
    /// Signer key is revoked and refused unconditionally (`"signer_revoked"`, `3`).
    SignerRevoked,
    /// Signature timestamp precedes the signing key's `valid_from_unix_millis` (`"precedes_key_validity"`, `4`).
    PrecedesKeyValidity,
    /// Signature timestamp exceeds a retired key's `retired_at_unix_millis` (`"exceeds_key_retirement"`, `5`).
    ExceedsKeyRetirement,
    /// Presented signature timestamp was zero (`"zero_signing_timestamp"`, `6`).
    ZeroSigningTimestamp,
}

/// Two-arm boundary admission return type for [`SignerTimestampDecision`].
pub type SignerTimestampDecisionAdmissionReturn =
    Result<SignerTimestampDecision, ArtifactVerifierDeclarationError>;

/// Closed release-version downgrade comparison policy (`IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DowngradeComparisonPolicy {
    /// Admits equal-version idempotent reinstalls and newer releases while refusing downgrades (`"allow_same_version_reinstall"`, `1`).
    AllowSameVersionReinstall,
    /// Requires strictly newer releases and refuses downgrades and same-version replays (`"require_strict_upgrade"`, `2`).
    RequireStrictUpgrade,
}

/// Two-arm boundary admission return type for [`DowngradeComparisonPolicy`].
pub type DowngradeComparisonPolicyAdmissionReturn =
    Result<DowngradeComparisonPolicy, ArtifactVerifierDeclarationError>;

/// Closed policy governing the optional post-quantum `ML-DSA-87` rotation-anchor slot (`XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RotationAnchorRequirement {
    /// Optional rotation anchor may be omitted or present (`"not_required"`, `1`).
    NotRequired,
    /// Requires an initial or rotation-guarded `ML-DSA-87` post-quantum anchor (`"require_initial_or_rotated_ml_dsa_87"`, `2`).
    RequireInitialOrRotatedMlDsa87,
    /// Requires a rotation-guarded self-signed `ML-DSA-87` post-quantum anchor (`"require_rotation_guarded_ml_dsa_87"`, `3`).
    RequireRotationGuardedMlDsa87,
}

/// Two-arm boundary admission return type for [`RotationAnchorRequirement`].
pub type RotationAnchorRequirementAdmissionReturn =
    Result<RotationAnchorRequirement, ArtifactVerifierDeclarationError>;

/// Closed policy governing the optional single-use authorization ticket slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUseTicketRequirement {
    /// Single-use authorization ticket is optional (`"not_required"`, `1`).
    NotRequired,
    /// Requires an unscoped public `PresenceConfirmationNonce` single-use ticket (`"require_presence_confirmation_nonce"`, `2`).
    RequirePresenceConfirmationNonce,
    /// Requires an unscoped secret `VerificationSecret` single-use ticket (`"require_verification_secret"`, `3`).
    RequireVerificationSecret,
}

/// Two-arm boundary admission return type for [`SingleUseTicketRequirement`].
pub type SingleUseTicketRequirementAdmissionReturn =
    Result<SingleUseTicketRequirement, ArtifactVerifierDeclarationError>;

/// Closed identifier naming every input slot of [`super::ArtifactVerifierInput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierInputSlot {
    /// Required signed-artifact bundle slot (`"signed_bundle"`, `1`).
    SignedBundle,
    /// Required provenance-bundle slot (`"provenance_bundle"`, `2`).
    ProvenanceBundle,
    /// Required compatibility-suite identifier slot (`"compatibility_suite"`, `3`).
    CompatibilitySuite,
    /// Required signer handshake key-commitment slot (`"signer_key_commitment"`, `4`).
    SignerKeyCommitment,
    /// Optional post-quantum rotation-anchor slot (`"rotation_anchor"`, `5`).
    RotationAnchor,
    /// Optional single-use authorization-ticket slot (`"single_use_ticket"`, `6`).
    SingleUseTicket,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierInputSlot`].
pub type ArtifactVerifierInputSlotAdmissionReturn =
    Result<ArtifactVerifierInputSlot, ArtifactVerifierDeclarationError>;

/// Closed identifier naming every required non-empty set in [`super::ArtifactVerifierDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierRequiredSlotSet {
    /// Accepted signed-artifact bundle forms (`"accepted_bundle_forms"`, `1`).
    AcceptedBundleForms,
    /// Accepted provenance-bundle forms (`"accepted_provenance_forms"`, `2`).
    AcceptedProvenanceForms,
    /// Accepted host target OS values (`"accepted_target_oses"`, `3`).
    AcceptedTargetOses,
    /// Accepted host target CPU architectures (`"accepted_target_architectures"`, `4`).
    AcceptedTargetArchitectures,
    /// Accepted native artifact roles (`"accepted_artifact_roles"`, `5`).
    AcceptedArtifactRoles,
    /// Accepted update channels (`"accepted_update_channels"`, `6`).
    AcceptedUpdateChannels,
    /// Accepted compatibility-suite form descriptors (`"accepted_compatibility_suite_forms"`, `7`).
    AcceptedCompatibilitySuiteForms,
    /// Accepted signer key-commitment form descriptors (`"accepted_signer_commitment_forms"`, `8`).
    AcceptedSignerCommitmentForms,
    /// Emitted verified-attestation form descriptors (`"emitted_attestation_forms"`, `9`).
    EmittedAttestationForms,
    /// Required cross-slot relations (`"required_cross_slot_relations"`, `10`).
    RequiredCrossSlotRelations,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierRequiredSlotSet`].
pub type ArtifactVerifierRequiredSlotSetAdmissionReturn =
    Result<ArtifactVerifierRequiredSlotSet, ArtifactVerifierDeclarationError>;

/// Closed identifier naming every declared cross-slot coherence relation enforced during verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierCrossSlotRelation {
    /// Provenance bundle matches signed-bundle digest and compatible bundle form (`"provenance_matches_bundle_digest_and_form"`, `1`).
    ProvenanceMatchesBundleDigestAndForm,
    /// Signed bundle signer matches the handshake key-commitment slot (`"bundle_signer_matches_handshake_commitment"`, `2`).
    BundleSignerMatchesHandshakeCommitment,
    /// Provenance compatibility-suite digest matches the compatibility-suite slot (`"provenance_suite_matches_compatibility_suite"`, `3`).
    ProvenanceSuiteMatchesCompatibilitySuite,
    /// Signed bundle target matrix and release version match plan policy and floor (`"bundle_target_matches_plan_matrix_and_floor"`, `4`).
    BundleTargetMatchesPlanMatrixAndFloor,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierCrossSlotRelation`].
pub type ArtifactVerifierCrossSlotRelationAdmissionReturn =
    Result<ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclarationError>;

/// Closed crash-repetition behavior declaration for `artifact-verifier-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierCrashRepetition {
    /// Stateless idempotent pre-execution verification safe to repeat identically (`"stateless_idempotent_verification"`, `1`).
    StatelessIdempotentVerification,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierCrashRepetition`].
pub type ArtifactVerifierCrashRepetitionAdmissionReturn =
    Result<ArtifactVerifierCrashRepetition, ArtifactVerifierDeclarationError>;

/// Closed side-effect declaration for `artifact-verifier-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierSideEffectDeclaration {
    /// Read-only pre-execution signature verification performing zero irreversible external effects (`"non_irreversible_pre_execution_check"`, `1`).
    NonIrreversiblePreExecutionCheck,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierSideEffectDeclaration`].
pub type ArtifactVerifierSideEffectDeclarationAdmissionReturn =
    Result<ArtifactVerifierSideEffectDeclaration, ArtifactVerifierDeclarationError>;

/// Closed inner-family selection policy for leaf `artifact-verifier-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierInnerSelectionPolicy {
    /// Member delegates to zero inner families (`"zero_inner_families"`, `1`).
    ZeroInnerFamilies,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierInnerSelectionPolicy`].
pub type ArtifactVerifierInnerSelectionPolicyAdmissionReturn =
    Result<ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierDeclarationError>;

/// Closed bounded form descriptor for [`super::SignedArtifactBundle`] (`SI-04`, `IC-02`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignedArtifactBundleFormDescriptor {
    /// Sigstore `cosign` certificate and Rekor bundle (`"signed_bundle_sigstore_cosign"`, `1`).
    SigstoreCosignBundle,
    /// Windows Microsoft Authenticode PKCS#7 signed binary (`"signed_bundle_authenticode_binary"`, `2`).
    AuthenticodeSignedBinary,
    /// macOS Apple Developer ID notarized ticket (`"signed_bundle_apple_notarized_ticket"`, `3`).
    AppleNotarizedTicket,
}

/// Two-arm boundary admission return type for [`SignedArtifactBundleFormDescriptor`].
pub type SignedArtifactBundleFormDescriptorAdmissionReturn =
    Result<SignedArtifactBundleFormDescriptor, ArtifactVerifierDeclarationError>;

/// Closed bounded form descriptor for [`super::ArtifactProvenanceBundle`] (`SI-04`, `XA-08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactProvenanceFormDescriptor {
    /// Sigstore transparency-log inclusion attestation (`"provenance_transparency_log_attestation"`, `1`).
    TransparencyLogAttestation,
    /// Authenticode RFC 3161 timestamped countersignature (`"provenance_timestamped_countersignature"`, `2`).
    TimestampedCounterSignature,
    /// Apple stapled notarization receipt (`"provenance_stapled_notarization_receipt"`, `3`).
    StapledNotarizationReceipt,
}

/// Two-arm boundary admission return type for [`ArtifactProvenanceFormDescriptor`].
pub type ArtifactProvenanceFormDescriptorAdmissionReturn =
    Result<ArtifactProvenanceFormDescriptor, ArtifactVerifierDeclarationError>;

/// Closed bounded form descriptor for [`super::VerifiedArtifactAttestation`] (`SI-04`, `IC-02`, `XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifiedArtifactAttestationFormDescriptor {
    /// Fresh standalone executable or system installer activation attestation (`"verified_artifact_fresh_install_activation"`, `1`).
    FreshInstallActivation,
    /// Atomic update cutover activation attestation (`"verified_artifact_atomic_upgrade_cutover"`, `2`).
    AtomicUpgradeCutover,
}

/// Two-arm boundary admission return type for [`VerifiedArtifactAttestationFormDescriptor`].
pub type VerifiedArtifactAttestationFormDescriptorAdmissionReturn =
    Result<VerifiedArtifactAttestationFormDescriptor, ArtifactVerifierDeclarationError>;
