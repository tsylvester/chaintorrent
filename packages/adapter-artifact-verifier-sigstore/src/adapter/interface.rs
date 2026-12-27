//! Public telemetry target constant, adapter parameter and owned adapter structs, and four-slot standalone adapter constructor signature types for [`super`].

use crate::declaration::SigstoreVerifierDeclaration;

/// Direct `tracing` span and event target emitted by [`SigstoreArtifactVerifierAdapter`] (`RO-04`, `RO-05@v2`).
pub const SIGSTORE_VERIFIER_TELEMETRY_TARGET: &str = "adapter_artifact_verifier_sigstore::adapter";

/// Validated constructor parameters sealing [`SigstoreVerifierDeclaration`] for [`SigstoreArtifactVerifierAdapter::from_validated`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigstoreArtifactVerifierAdapterParams {
    /// Pre-fold validated Sigstore declaration pairing canonical `ArtifactVerifierDeclaration` with validated `SigstoreVerifierSettings`.
    pub declaration: SigstoreVerifierDeclaration,
}

/// Concrete `Send`-future [`artifact_verifier_port::port::IArtifactVerifierPort`] adapter for `ArtifactVerifierIdentifier::Sigstore` across Linux, macOS, and Windows release archives (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CONSTRUCT-ADAPTER-AND-REGISTER
/// // Contract: SigstoreArtifactVerifierAdapter::from_validated seals a validated SigstoreVerifierDeclaration, renders secret-free Debug metadata, and wires RegisteredArtifactVerifierMember via into_registered_member.
/// // Arrange: a validated SigstoreVerifierDeclaration constructed from shipped default SigstoreVerifierSettings.
/// // Act: construct SigstoreArtifactVerifierAdapter via from_validated, inspect accessors and Debug output, and convert via into_registered_member.
/// // Assert: identifier is Sigstore, trusted_root_id appears in Debug output, and the registered member carries Sigstore.
/// use adapter_artifact_verifier_sigstore::adapter::{
///     SigstoreArtifactVerifierAdapter, SigstoreArtifactVerifierAdapterParams,
/// };
/// use adapter_artifact_verifier_sigstore::declaration::{
///     SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration,
///     ValidatedSigstoreDeclarationParams,
/// };
/// use adapter_artifact_verifier_sigstore::settings::SigstoreVerifierSettings;
///
/// // Arrange
/// let declaration = SigstoreVerifierDeclaration::from_validated(
///     ValidatedSigstoreDeclarationParams {
///         settings: SigstoreVerifierSettings::shipped_defaults(),
///     },
/// );
/// let expected_root_id = declaration.settings().trusted_root_id().to_owned();
///
/// // Act
/// let adapter = SigstoreArtifactVerifierAdapter::from_validated(
///     SigstoreArtifactVerifierAdapterParams {
///         declaration: declaration.clone(),
///     },
/// );
/// let rendered = format!("{adapter:?}");
/// let identifier = adapter.identifier();
/// let settings_root = adapter.settings().trusted_root_id().to_owned();
/// let registered = adapter.into_registered_member();
///
/// // Assert
/// assert_eq!(identifier, SIGSTORE_VERIFIER_IDENTIFIER);
/// assert_eq!(settings_root, expected_root_id);
/// assert!(rendered.contains("sigstore"));
/// assert!(rendered.contains(&expected_root_id));
/// assert_eq!(registered.identifier(), SIGSTORE_VERIFIER_IDENTIFIER);
/// ```
pub struct SigstoreArtifactVerifierAdapter {
    pub(super) declaration: SigstoreVerifierDeclaration,
}

/// Fieldless collaborator slot for [`super::construct_sigstore_artifact_verifier_adapter`] under `ZeroInnerFamilies`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigstoreAdapterConstructionDeps {}

/// Fieldless parameter slot for [`super::construct_sigstore_artifact_verifier_adapter`]; validated declaration enters exclusively through [`SigstoreAdapterConstructionPayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigstoreAdapterConstructionParams {}

/// Validated payload slot carrying already-validated [`SigstoreVerifierDeclaration`] into [`super::construct_sigstore_artifact_verifier_adapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigstoreAdapterConstructionPayload {
    /// Pre-fold validated Sigstore declaration.
    pub declaration: SigstoreVerifierDeclaration,
}

/// Infallible return alias for [`super::construct_sigstore_artifact_verifier_adapter`].
pub type SigstoreAdapterConstructionReturn = SigstoreArtifactVerifierAdapter;

/// Function pointer alias matching [`super::construct_sigstore_artifact_verifier_adapter`].
pub type ConstructSigstoreArtifactVerifierAdapterFn = fn(
    &SigstoreAdapterConstructionDeps,
    SigstoreAdapterConstructionParams,
    SigstoreAdapterConstructionPayload,
) -> SigstoreAdapterConstructionReturn;
