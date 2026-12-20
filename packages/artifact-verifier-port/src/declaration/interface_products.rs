//! Public release-version, signer-trust, and boundary-product types for [`super`].

use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierIdentifier, NativeArtifactRole,
    SignedArtifactBundleFormDescriptor, SigningKeyLifecycleState,
    VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_error::ArtifactVerifierDeclarationError;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type ArtifactVerifierProductDigestReturn =
    Result<KeyedDigest, ArtifactVerifierDeclarationError>;

/// Constructor parameters for [`ArtifactReleaseVersion::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactReleaseVersionConstructorParams {
    /// Major release component.
    pub major: u32,
    /// Minor release component.
    pub minor: u32,
    /// Patch release component.
    pub patch: u32,
    /// Monotonic build-sequence tie-breaker component.
    pub build_sequence: u64,
}

/// Two-arm constructor return type for [`ArtifactReleaseVersion::try_new`].
pub type ArtifactReleaseVersionReturn =
    Result<ArtifactReleaseVersion, ArtifactVerifierDeclarationError>;

/// Non-zero lexicographically ordered release version enforcing downgrade refusal (`IC-02`).
///
/// # Examples
///
/// ```
/// // Covers: IC-02, BRANCH-VERSION-TRY-NEW-VALID, BRANCH-VERSION-FLOOR-REINSTALL-POLICY, BRANCH-VERSION-FLOOR-STRICT-UPGRADE-POLICY
/// // Contract: ArtifactReleaseVersion::try_new admits non-zero versions and satisfies_floor distinguishes reinstall vs strict upgrade.
/// // Arrange: two identical 1.2.3+10 versions and one newer 1.2.3+11 version.
/// // Act: evaluate satisfies_floor under AllowSameVersionReinstall and RequireStrictUpgrade.
/// // Assert: equal version passes AllowSameVersionReinstall, fails RequireStrictUpgrade, and newer version passes both.
/// use artifact_verifier_port::declaration::{
///     ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams,
///     ArtifactVerifierDeclarationError, DowngradeComparisonPolicy,
/// };
///
/// // Arrange
/// let floor = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
///     major: 1,
///     minor: 2,
///     patch: 3,
///     build_sequence: 10,
/// })?;
/// let next = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
///     major: 1,
///     minor: 2,
///     patch: 3,
///     build_sequence: 11,
/// })?;
///
/// // Act
/// let same_reinstall = floor.satisfies_floor(floor, DowngradeComparisonPolicy::AllowSameVersionReinstall);
/// let same_upgrade = floor.satisfies_floor(floor, DowngradeComparisonPolicy::RequireStrictUpgrade);
/// let next_upgrade = next.satisfies_floor(floor, DowngradeComparisonPolicy::RequireStrictUpgrade);
///
/// // Assert
/// assert!(same_reinstall);
/// assert!(!same_upgrade);
/// assert!(next_upgrade);
/// # Ok::<(), ArtifactVerifierDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactReleaseVersion {
    pub(super) major: u32,
    pub(super) minor: u32,
    pub(super) patch: u32,
    pub(super) build_sequence: u64,
}

/// Constructor parameters for [`TrustedSignerKeyId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustedSignerKeyIdConstructorParams {
    /// Closed cryptographic signature scheme owning the signer key commitment.
    pub scheme_id: SignatureSchemeId,
    /// Non-zero `64`-byte signer public-key commitment.
    pub key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Two-arm constructor return type for [`TrustedSignerKeyId::try_new`].
pub type TrustedSignerKeyIdReturn = Result<TrustedSignerKeyId, ArtifactVerifierDeclarationError>;

/// Ordered non-zero signer-key identifier indexing deterministic `BTreeMap` trust stores (`XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustedSignerKeyId {
    pub(super) scheme_id: SignatureSchemeId,
    pub(super) key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Closed lifecycle specification admitted by [`SignerKeyTrustRule::try_new`] (`XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignerKeyTrustRuleSpec {
    /// Active signing key valid for signatures timestamped at or after `valid_from_unix_millis`.
    Active {
        /// Nonzero inclusive validity start timestamp in Unix milliseconds.
        valid_from_unix_millis: u64,
    },
    /// Rotated historical signing key valid strictly within `[valid_from_unix_millis, retired_at_unix_millis]`.
    RetiredHistorical {
        /// Nonzero inclusive validity start timestamp in Unix milliseconds.
        valid_from_unix_millis: u64,
        /// Nonzero inclusive retirement cutoff timestamp in Unix milliseconds (`>= valid_from_unix_millis`).
        retired_at_unix_millis: u64,
    },
    /// Unconditionally revoked signing key refused regardless of signing timestamp.
    Revoked {
        /// Nonzero revocation timestamp in Unix milliseconds.
        revoked_at_unix_millis: u64,
    },
}

/// Constructor parameters for [`SignerKeyTrustRule::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignerKeyTrustRuleConstructorParams {
    /// Closed signer lifecycle specification to validate.
    pub spec: SignerKeyTrustRuleSpec,
}

/// Two-arm constructor return type for [`SignerKeyTrustRule::try_new`].
pub type SignerKeyTrustRuleReturn = Result<SignerKeyTrustRule, ArtifactVerifierDeclarationError>;

/// Validated signing-key lifecycle trust rule evaluating signing timestamps fail-closed (`XA-08`).
///
/// # Examples
///
/// ```
/// // Covers: XA-08, BRANCH-TRUST-RULE-TRY-NEW-VALID, BRANCH-TRUST-RULE-EVALUATE-HISTORICAL-ADMITTED, BRANCH-TRUST-RULE-EVALUATE-WINDOW-OR-REVOCATION-REFUSED
/// // Contract: RetiredHistorical rules admit signatures within [valid_from, retired_at] and refuse post-retirement timestamps.
/// // Arrange: RetiredHistorical SignerKeyTrustRule spanning 1_000..=2_000 Unix milliseconds.
/// // Act: evaluate signing timestamps 1_500 and 2_001.
/// // Assert: 1_500 returns HistoricalWindowAdmitted and 2_001 returns ExceedsKeyRetirement.
/// use artifact_verifier_port::declaration::{
///     ArtifactVerifierDeclarationError, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams,
///     SignerKeyTrustRuleSpec, SignerTimestampDecision, SigningKeyLifecycleState,
/// };
///
/// // Arrange
/// let rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
///     spec: SignerKeyTrustRuleSpec::RetiredHistorical {
///         valid_from_unix_millis: 1_000,
///         retired_at_unix_millis: 2_000,
///     },
/// })?;
///
/// // Act
/// let in_window = rule.evaluate_signing_time(1_500);
/// let post_retirement = rule.evaluate_signing_time(2_001);
///
/// // Assert
/// assert_eq!(rule.lifecycle_state(), SigningKeyLifecycleState::RetiredHistorical);
/// assert_eq!(in_window, SignerTimestampDecision::HistoricalWindowAdmitted);
/// assert_eq!(post_retirement, SignerTimestampDecision::ExceedsKeyRetirement);
/// # Ok::<(), ArtifactVerifierDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignerKeyTrustRule {
    pub(super) spec: SignerKeyTrustRuleSpec,
}

/// Decoded typed view for [`SignedArtifactBundle`] (`SI-04`, `IC-02`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignedArtifactBundleView {
    /// Target host operating system admitted by the bundle form's verifier.
    pub target_os: ArtifactTargetOs,
    /// Target host CPU architecture.
    pub target_arch: ArtifactTargetArchitecture,
    /// Native executable, installer, or atomic update package role.
    pub artifact_role: NativeArtifactRole,
    /// Release update channel.
    pub update_channel: ArtifactUpdateChannel,
    /// Monotonic candidate release version.
    pub release_version: ArtifactReleaseVersion,
    /// Candidate binary byte length (`MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES`).
    pub artifact_byte_length: u64,
    /// Non-zero `64`-byte `SHA-512` digest of the candidate binary.
    pub artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed signature scheme identifying the bundle signer.
    pub signer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte signer key commitment.
    pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Raw ecosystem signature-bundle payload bounded to `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`.
    pub signature_bundle_bytes: Vec<u8>,
}

/// Form-encoder input parameters for [`SignedArtifactBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignedArtifactBundleConstructorParams {
    /// Closed signed-artifact bundle form descriptor.
    pub form_descriptor: SignedArtifactBundleFormDescriptor,
    /// Typed bundle view to validate and serialize.
    pub view: SignedArtifactBundleView,
}

/// Receipt-decoder conformance parameters for [`SignedArtifactBundle::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedArtifactBundleReceiptParams {
    /// Expected signed-artifact bundle form descriptor accepted by the consumer.
    pub accepted_form: SignedArtifactBundleFormDescriptor,
}

/// Two-arm form-encoder return type for [`SignedArtifactBundle::try_new`].
pub type SignedArtifactBundleTryNewReturn =
    Result<SignedArtifactBundle, ArtifactVerifierDeclarationError>;

/// Two-arm receipt-decoder return type for [`SignedArtifactBundle::decode_receipt`].
pub type SignedArtifactBundleDecodeReceiptReturn =
    Result<SignedArtifactBundleView, ArtifactVerifierDeclarationError>;

/// Owned signed-artifact bundle boundary product pairing [`SignedArtifactBundleFormDescriptor`] with a private `V1`-versioned canonical big-endian encoding (`SI-04`, `IC-02`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04, IC-02, S30, BRANCH-BUNDLE-ENCODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR, BRANCH-RECEIPT-DECODE-VALID
/// // Contract: SignedArtifactBundle::try_new encodes valid bundle views under V1 framing and decode_receipt round-trips them cleanly.
/// // Arrange: SigstoreCosignBundle view for Linux x86_64 release 1.0.0+1 with non-zero digests and signature payload.
/// // Act: encode via SignedArtifactBundle::try_new, read form_descriptor(), and decode via decode_receipt.
/// // Assert: form_descriptor equals SigstoreCosignBundle and decoded view equals the input view.
/// use artifact_verifier_port::declaration::{
///     ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture,
///     ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierDeclarationError, NativeArtifactRole,
///     SignedArtifactBundle, SignedArtifactBundleConstructorParams,
///     SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParams,
///     SignedArtifactBundleView,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let view = SignedArtifactBundleView {
///     target_os: ArtifactTargetOs::Linux,
///     target_arch: ArtifactTargetArchitecture::X86_64,
///     artifact_role: NativeArtifactRole::StandaloneExecutable,
///     update_channel: ArtifactUpdateChannel::Stable,
///     release_version: ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
///         major: 1,
///         minor: 0,
///         patch: 0,
///         build_sequence: 1,
///     })?,
///     artifact_byte_length: 4_096,
///     artifact_sha512_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     signer_scheme: SignatureSchemeId::MlDsa87,
///     signer_key_commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     signature_bundle_bytes: vec![0xAA_u8; 32],
/// };
///
/// // Act
/// let bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
///     form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
///     view: view.clone(),
/// })?;
/// let form = bundle.form_descriptor();
/// let decoded = bundle.decode_receipt(SignedArtifactBundleReceiptParams {
///     accepted_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
/// })?;
///
/// // Assert
/// assert_eq!(form, SignedArtifactBundleFormDescriptor::SigstoreCosignBundle);
/// assert_eq!(decoded, view);
/// # Ok::<(), ArtifactVerifierDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignedArtifactBundle {
    pub(super) form_descriptor: SignedArtifactBundleFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`ArtifactProvenanceBundle`] (`SI-04`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArtifactProvenanceBundleView {
    /// Non-zero `64`-byte digest binding provenance to the signed-artifact bundle.
    pub bundle_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte compatibility-suite digest attested alongside the artifact.
    pub compatibility_suite_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Nonzero signing timestamp in Unix milliseconds (`>= 1`).
    pub signed_at_unix_millis: u64,
    /// Nonzero transparency-log index or stapled ticket sequence number (`>= 1`).
    pub transparency_or_ticket_sequence: u64,
    /// Raw provenance payload bounded to `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`.
    pub provenance_payload_bytes: Vec<u8>,
}

/// Form-encoder input parameters for [`ArtifactProvenanceBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArtifactProvenanceBundleConstructorParams {
    /// Closed provenance-bundle form descriptor.
    pub form_descriptor: ArtifactProvenanceFormDescriptor,
    /// Typed provenance view to validate and serialize.
    pub view: ArtifactProvenanceBundleView,
}

/// Receipt-decoder conformance parameters for [`ArtifactProvenanceBundle::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ArtifactProvenanceBundleReceiptParams {
    /// Expected provenance-bundle form descriptor accepted by the consumer.
    pub accepted_form: ArtifactProvenanceFormDescriptor,
}

/// Two-arm form-encoder return type for [`ArtifactProvenanceBundle::try_new`].
pub type ArtifactProvenanceBundleTryNewReturn =
    Result<ArtifactProvenanceBundle, ArtifactVerifierDeclarationError>;

/// Two-arm receipt-decoder return type for [`ArtifactProvenanceBundle::decode_receipt`].
pub type ArtifactProvenanceBundleDecodeReceiptReturn =
    Result<ArtifactProvenanceBundleView, ArtifactVerifierDeclarationError>;

/// Owned provenance-bundle boundary product pairing [`ArtifactProvenanceFormDescriptor`] with a private `V1`-versioned canonical big-endian encoding (`SI-04`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArtifactProvenanceBundle {
    pub(super) form_descriptor: ArtifactProvenanceFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`VerifiedArtifactAttestation`] (`SI-04`, `IC-02`, `XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedArtifactAttestationView {
    /// Verifier member that produced this pre-execution attestation.
    pub verifier: ArtifactVerifierIdentifier,
    /// Verified host target operating system admitted by `verifier`.
    pub target_os: ArtifactTargetOs,
    /// Verified host target CPU architecture.
    pub target_arch: ArtifactTargetArchitecture,
    /// Verified native artifact role admitted by the attestation form descriptor.
    pub artifact_role: NativeArtifactRole,
    /// Verified update channel.
    pub update_channel: ArtifactUpdateChannel,
    /// Verified monotonic release version.
    pub release_version: ArtifactReleaseVersion,
    /// Verified candidate artifact byte length (`MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES`).
    pub artifact_byte_length: u64,
    /// Verified non-zero `64`-byte artifact `SHA-512` digest.
    pub artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Verified signer signature scheme.
    pub verified_signer_scheme: SignatureSchemeId,
    /// Verified non-zero `64`-byte signer key commitment.
    pub verified_signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Verified non-revoked signing-key lifecycle state (`Active` or `RetiredHistorical`).
    pub signer_lifecycle_state: SigningKeyLifecycleState,
    /// Verified non-zero `64`-byte compatibility-suite digest.
    pub compatibility_suite_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Nonzero pre-execution verification timestamp in Unix milliseconds (`>= 1`).
    pub verified_at_unix_millis: u64,
}

/// Form-encoder input parameters for [`VerifiedArtifactAttestation::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedArtifactAttestationConstructorParams {
    /// Closed verified-attestation form descriptor.
    pub form_descriptor: VerifiedArtifactAttestationFormDescriptor,
    /// Typed verified-attestation view to validate and serialize.
    pub view: VerifiedArtifactAttestationView,
}

/// Receipt-decoder conformance parameters for [`VerifiedArtifactAttestation::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedArtifactAttestationReceiptParams {
    /// Expected verified-attestation form descriptor accepted by the consumer.
    pub accepted_form: VerifiedArtifactAttestationFormDescriptor,
}

/// Two-arm form-encoder return type for [`VerifiedArtifactAttestation::try_new`].
pub type VerifiedArtifactAttestationTryNewReturn =
    Result<VerifiedArtifactAttestation, ArtifactVerifierDeclarationError>;

/// Two-arm receipt-decoder return type for [`VerifiedArtifactAttestation::decode_receipt`].
pub type VerifiedArtifactAttestationDecodeReceiptReturn =
    Result<VerifiedArtifactAttestationView, ArtifactVerifierDeclarationError>;

/// Owned pre-execution verified-attestation boundary product pairing [`VerifiedArtifactAttestationFormDescriptor`] with a private `237`-byte `V1`-versioned canonical big-endian encoding (`SI-04`, `IC-02`, `XA-08`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedArtifactAttestation {
    pub(super) form_descriptor: VerifiedArtifactAttestationFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
