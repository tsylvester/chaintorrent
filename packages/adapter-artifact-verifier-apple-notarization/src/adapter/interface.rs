//! Public tracing target constant, adapter parameter/construction/owned-adapter surface, and `test-support` fault-injection and fixture types for [`super`].

#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU8;

#[cfg(any(test, feature = "test-support"))]
use artifact_verifier_port::declaration::{
    ArtifactReleaseVersion, ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierInput, NativeArtifactRole, TrustedSignerKeyId,
};
#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::AppleNotarizationMemberDeclaration;
#[cfg(any(test, feature = "test-support"))]
use crate::error::SecurityFrameworkFailureReason;

/// Public `tracing` target used by every span and event emitted by [`super`] (`RO-04`, `RO-05@v2`).
pub const APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET: &str =
    "adapter_artifact_verifier_apple_notarization::adapter";

/// Parameter struct carrying an already-validated [`AppleNotarizationMemberDeclaration`] for [`AppleNotarizationVerifierAdapter::from_member_declaration`] (`IC-02`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationVerifierAdapterParams {
    /// Already-validated Apple Notarization member declaration pairing the static macOS-only declaration with validated settings.
    pub member_declaration: AppleNotarizationMemberDeclaration,
}

/// Fieldless dependencies slot for [`super::build_apple_notarization_verifier_adapter`] (`APPLE_NOTARIZATION_INNER_SELECTION_POLICY` is `ZeroInnerFamilies`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppleNotarizationVerifierConstructionDeps {}

/// Fieldless parameters slot for [`super::build_apple_notarization_verifier_adapter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppleNotarizationVerifierConstructionParams {}

/// Payload slot carrying the validated [`AppleNotarizationMemberDeclaration`] into [`super::build_apple_notarization_verifier_adapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationVerifierConstructionPayload {
    /// Already-validated Apple Notarization member declaration.
    pub member_declaration: AppleNotarizationMemberDeclaration,
}

/// Infallible return type of [`super::build_apple_notarization_verifier_adapter`].
pub type AppleNotarizationVerifierConstructionReturn = AppleNotarizationVerifierAdapter;

/// Strict four-slot standalone function pointer type for [`super::build_apple_notarization_verifier_adapter`].
pub type AppleNotarizationVerifierConstructionFn =
    fn(
        &AppleNotarizationVerifierConstructionDeps,
        AppleNotarizationVerifierConstructionParams,
        AppleNotarizationVerifierConstructionPayload,
    ) -> AppleNotarizationVerifierConstructionReturn;

/// Private process-boundary verification backend keeping OS and cryptographic library types strictly private inside [`super`] (`S30@v2`).
pub(super) enum AppleNotarizationBackend {
    /// Production cryptographic and process-boundary verification backend.
    Production,
    /// Test-support backend injecting a bounded number of transient failures before delegating to production verification.
    #[cfg(any(test, feature = "test-support"))]
    TransientThenOperational {
        remaining_failures: AtomicU8,
        reason: SecurityFrameworkFailureReason,
    },
    /// Test-support backend injecting a permanent `Security.framework` runtime boundary failure.
    #[cfg(any(test, feature = "test-support"))]
    PermanentSecurityFrameworkFailure {
        reason: SecurityFrameworkFailureReason,
        os_status: Option<i32>,
    },
}

/// Owned `Send + Sync + 'static` Apple Developer ID and stapled notarization `IArtifactVerifierPort` adapter (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IC-02, XA-04, S30@v2, BRANCH-ADAPTER-CONSTRUCT-AND-INSPECT
/// // Contract: AppleNotarizationVerifierAdapter binds a validated AppleNotarizationMemberDeclaration infallibly, exposes macOS-only metadata, and renders secret-free Debug output.
/// // Arrange: shipped fail-closed settings sealed inside AppleNotarizationMemberDeclaration.
/// // Act: construct AppleNotarizationVerifierAdapter via build_apple_notarization_verifier_adapter, query accessors, and format via Debug.
/// // Assert: identifier is AppleNotarization, target_os is Macos, declaration and settings match the input, and Debug names the adapter without secret bytes.
/// use adapter_artifact_verifier_apple_notarization::adapter::{
///     AppleNotarizationVerifierConstructionDeps, AppleNotarizationVerifierConstructionParams,
///     AppleNotarizationVerifierConstructionPayload, build_apple_notarization_verifier_adapter,
/// };
/// use adapter_artifact_verifier_apple_notarization::declaration::{
///     APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
///     AppleNotarizationMemberDeclaration, AppleNotarizationMemberDeclarationParams,
/// };
/// use adapter_artifact_verifier_apple_notarization::settings::AppleNotarizationVerifierSettings;
///
/// // Arrange
/// let settings = AppleNotarizationVerifierSettings::shipped_defaults();
/// let member_declaration = AppleNotarizationMemberDeclaration::from_validated_settings(
///     AppleNotarizationMemberDeclarationParams {
///         settings: settings.clone(),
///     },
/// );
/// let deps = AppleNotarizationVerifierConstructionDeps::empty();
/// let params = AppleNotarizationVerifierConstructionParams::empty();
/// let payload = AppleNotarizationVerifierConstructionPayload {
///     member_declaration: member_declaration.clone(),
/// };
///
/// // Act
/// let adapter = build_apple_notarization_verifier_adapter(&deps, params, payload);
/// let debug_text = format!("{adapter:?}");
///
/// // Assert
/// assert_eq!(adapter.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
/// assert_eq!(adapter.target_os(), APPLE_NOTARIZATION_TARGET_OS);
/// assert_eq!(adapter.member_declaration(), &member_declaration);
/// assert_eq!(adapter.declaration(), member_declaration.declaration());
/// assert_eq!(adapter.settings(), &settings);
/// assert!(debug_text.contains("AppleNotarizationVerifierAdapter"));
/// assert!(debug_text.contains("apple_notarization"));
/// assert!(debug_text.contains("macos"));
/// ```
pub struct AppleNotarizationVerifierAdapter {
    pub(super) member_declaration: AppleNotarizationMemberDeclaration,
    pub(super) backend: AppleNotarizationBackend,
}

/// Closed test-backend fault-injection configuration for [`super`] (`S30@v2`, `RO-04`, `RO-05@v2`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppleNotarizationTestBackendMode {
    /// Normal operational cryptographic verification.
    Operational,
    /// Injects `fail_attempts` transient failures of `reason` before delegating to operational cryptographic verification.
    TransientThenOperational {
        /// Number of initial attempts that fail transiently before succeeding.
        fail_attempts: u8,
        /// Closed `Security.framework` transient failure classification.
        reason: SecurityFrameworkFailureReason,
    },
    /// Always fails with a `Security.framework` runtime boundary error carrying optional numeric `OSStatus`.
    PermanentSecurityFrameworkFailure {
        /// Closed `Security.framework` failure classification.
        reason: SecurityFrameworkFailureReason,
        /// Optional numeric macOS `OSStatus` error code.
        os_status: Option<i32>,
    },
}

/// Deterministic signed-artifact and stapled notarization receipt fixture parameters (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationTestFixtureParams {
    /// Target host operating system embedded in the signed artifact bundle.
    pub target_os: ArtifactTargetOs,
    /// Target host CPU architecture embedded in the signed artifact bundle.
    pub target_arch: ArtifactTargetArchitecture,
    /// Native artifact role embedded in the signed artifact bundle.
    pub artifact_role: NativeArtifactRole,
    /// Release update channel embedded in the signed artifact bundle.
    pub update_channel: ArtifactUpdateChannel,
    /// Monotonic release version embedded in the signed artifact bundle.
    pub release_version: ArtifactReleaseVersion,
    /// Candidate binary bytes hashed via `SHA-512`.
    pub artifact_bytes: Vec<u8>,
    /// Closed signature scheme used to sign the Developer ID ticket (`EcdsaP256` or `MlDsa87`).
    pub signer_scheme: SignatureSchemeId,
    /// Deterministic `32`-byte seed deriving the Developer ID signing key.
    pub signer_seed: [u8; 32],
    /// Deterministic `32`-byte seed deriving the Apple notary signing key.
    pub notary_seed: [u8; 32],
    /// Trusted Apple Developer ID root identifier embedded in both ticket and receipt.
    pub trusted_root_id: String,
    /// Developer ID certificate chain depth embedded in the ticket.
    pub cert_chain_depth: u8,
    /// Whether macOS Hardened Runtime is enabled in the ticket and receipt.
    pub hardened_runtime: bool,
    /// Stapled notarization ticket format version.
    pub ticket_version: u8,
    /// Non-zero `64`-byte compatibility-suite digest bound into the provenance bundle and suite slot.
    pub compatibility_suite_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Nonzero signing timestamp in Unix milliseconds.
    pub signed_at_unix_millis: u64,
    /// Nonzero stapled notarization ticket sequence number.
    pub ticket_sequence: u64,
    /// Closed form descriptor for the `HandshakeKeyCommitment` slot.
    pub signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Optional deterministic `32`-byte seed minting a valid self-signed `RotationGuardedMlDsa87` `PqKeyCommitment` anchor.
    pub rotation_anchor_seed: Option<[u8; 32]>,
    /// Optional closed form descriptor for a `SingleUseWrapper` ticket.
    pub single_use_ticket_form: Option<SingleUseFormDescriptor>,
    /// Optional raw bytes for the `SingleUseWrapper` ticket (matching `single_use_ticket_form` when `Some`).
    pub single_use_ticket_bytes: Option<Vec<u8>>,
}

/// Deterministic cryptographically signed Apple Developer ID and stapled notarization test fixture (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct AppleNotarizationTestFixture {
    /// Derived [`TrustedSignerKeyId`] matching the fixture's signing key.
    pub signer_key_id: TrustedSignerKeyId,
    /// Computed `SHA-512` digest of `artifact_bytes`.
    pub artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Computed `SHA-512` provenance bundle digest binding `signed_bundle`.
    pub bundle_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Ready-to-verify move-only [`ArtifactVerifierInput`].
    pub input: ArtifactVerifierInput,
}
