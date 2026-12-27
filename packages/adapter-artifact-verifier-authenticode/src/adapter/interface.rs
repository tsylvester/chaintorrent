//! Public telemetry target constant, constructor payload, and [`AuthenticodeArtifactVerifierAdapter`] process-boundary adapter surface for [`super`].

#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU8;

use crate::declaration::AuthenticodeVerifierDeclaration;

/// Canonical `tracing` target for all spans and structured outcome events emitted by [`AuthenticodeArtifactVerifierAdapter`] (`RO-04`, `RO-05@v2`).
pub const AUTHENTICODE_VERIFIER_TELEMETRY_TARGET: &str =
    "adapter_artifact_verifier_authenticode::adapter";

/// Constructor payload sealing a validated [`AuthenticodeVerifierDeclaration`] for [`AuthenticodeArtifactVerifierAdapter::new`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticodeArtifactVerifierAdapterParams {
    /// Validated settings-bound Authenticode declaration from [`crate::declaration`].
    pub declaration: AuthenticodeVerifierDeclaration,
}

/// Private operational or outer-edge `PreEffectFailure` execution posture confined strictly inside [`super`].
#[derive(Debug)]
pub(super) enum AuthenticodeEngineMode {
    /// Normal fail-closed Authenticode PKCS#7 and RFC 3161 verification.
    Operational,
    /// Non-Windows host platform refusal (`HostPlatformNotWindows`).
    #[cfg(any(test, feature = "test-support"))]
    HostPlatformNotWindows,
    /// Win32 trust provider unavailability failing for `remaining_failures` attempts before recovering (`u8::MAX` fails permanently).
    #[cfg(any(test, feature = "test-support"))]
    TrustProviderUnavailable {
        os_error_code: u32,
        remaining_failures: AtomicU8,
    },
    /// Fail-closed revocation authority unavailability failing for `remaining_failures` attempts before recovering (`u8::MAX` fails permanently).
    #[cfg(any(test, feature = "test-support"))]
    RevocationCheckUnavailable {
        os_error_code: u32,
        remaining_failures: AtomicU8,
    },
    /// Outer-edge verification timeout exceeding `call_deadline_millis`.
    #[cfg(any(test, feature = "test-support"))]
    VerificationDeadlineExceeded,
}

/// Private Authenticode verification engine isolating PKCS#7, RFC 3161, and `WinVerifyTrust` mechanics behind [`AuthenticodeArtifactVerifierAdapter`] (`S30@v2`).
pub(super) struct AuthenticodeVerificationEngine {
    pub(super) mode: AuthenticodeEngineMode,
}

impl AuthenticodeVerificationEngine {
    pub(super) const fn operational() -> Self {
        Self {
            mode: AuthenticodeEngineMode::Operational,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) const fn with_mode(mode: AuthenticodeEngineMode) -> Self {
        Self { mode }
    }
}

/// Process-boundary [`artifact_verifier_port::port::IArtifactVerifierPort`] adapter verifying Microsoft Authenticode PKCS#7 signatures and RFC 3161 countersignatures fail-closed (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-05@v2, BRANCH-ADAPTER-NEW-AND-ACCESSORS, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// // Contract: AuthenticodeArtifactVerifierAdapter::new seals a validated declaration infallibly, exposes read-only accessors, and formats secret-free Debug output.
/// // Arrange: default AuthenticodeVerifierDeclaration built from admitted AuthenticodeVerifierSettings.
/// // Act: construct AuthenticodeArtifactVerifierAdapter::new, query declaration/settings/member_id, and format Debug.
/// // Assert: member_id equals Authenticode, declaration matches input, and Debug includes adapter name and target OS without private internals.
/// use std::collections::BTreeSet;
/// use adapter_artifact_verifier_authenticode::adapter::{
///     AuthenticodeArtifactVerifierAdapter, AuthenticodeArtifactVerifierAdapterParams,
/// };
/// use adapter_artifact_verifier_authenticode::declaration::AuthenticodeVerifierDeclaration;
/// use adapter_artifact_verifier_authenticode::settings::{
///     AuthenticodeRevocationCheckMode, AuthenticodeSettingsSchemaVersion,
///     AuthenticodeVerifierSettings, AuthenticodeVerifierSettingsConstructorParams,
///     DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH, DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS,
///     DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS, DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
///     DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
///     DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_MAX_TRUSTED_ROOT_CERTS,
///     DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
/// };
/// use artifact_verifier_port::declaration::{
///     ArtifactTargetArchitecture, ArtifactUpdateChannel, ArtifactVerifierIdentifier,
///     NativeArtifactRole,
/// };
///
/// // Arrange
/// let settings = AuthenticodeVerifierSettings::try_new(
///     AuthenticodeVerifierSettingsConstructorParams {
///         schema_version: AuthenticodeSettingsSchemaVersion::V1,
///         allowed_target_architectures: BTreeSet::from([ArtifactTargetArchitecture::X86_64]),
///         allowed_artifact_roles: BTreeSet::from([NativeArtifactRole::StandaloneExecutable]),
///         allowed_update_channels: BTreeSet::from([ArtifactUpdateChannel::Stable]),
///         max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
///         max_signature_bundle_bytes: DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
///         max_provenance_payload_bytes: DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
///         max_trusted_signer_keys: DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
///         max_trusted_root_certs: DEFAULT_MAX_TRUSTED_ROOT_CERTS,
///         max_certificate_chain_depth: DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH,
///         max_countersignature_clock_skew_seconds: DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
///         revocation_check_mode: AuthenticodeRevocationCheckMode::OfflineCrlBundleOnly,
///         call_deadline_millis: DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS,
///         max_retry_attempts: DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS,
///         retry_base_backoff_millis: None,
///         retry_max_backoff_millis: None,
///     },
/// )?;
/// let declaration = AuthenticodeVerifierDeclaration::from_validated(settings.clone());
///
/// // Act
/// let adapter = AuthenticodeArtifactVerifierAdapter::new(
///     AuthenticodeArtifactVerifierAdapterParams {
///         declaration: declaration.clone(),
///     },
/// );
/// let debug_text = format!("{adapter:?}");
///
/// // Assert
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(adapter.settings(), &settings);
/// assert_eq!(adapter.member_id(), ArtifactVerifierIdentifier::Authenticode);
/// assert!(debug_text.contains("adapter-artifact-verifier-authenticode"));
/// assert!(debug_text.contains("authenticode"));
/// assert!(debug_text.contains("windows"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AuthenticodeArtifactVerifierAdapter {
    pub(super) declaration: AuthenticodeVerifierDeclaration,
    pub(super) engine: AuthenticodeVerificationEngine,
}
