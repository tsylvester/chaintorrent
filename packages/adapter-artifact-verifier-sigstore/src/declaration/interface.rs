//! Public constants, validated declaration wrapper, and four-slot standalone function signature types for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierSideEffectDeclaration,
    SignedArtifactBundleFormDescriptor,
};

use crate::settings::SigstoreVerifierSettings;

/// Static closed member identifier for Sigstore (`ArtifactVerifierIdentifier::Sigstore`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
pub const SIGSTORE_VERIFIER_IDENTIFIER: ArtifactVerifierIdentifier =
    ArtifactVerifierIdentifier::Sigstore;

/// Static signed-artifact bundle form accepted by Sigstore (`SignedArtifactBundleFormDescriptor::SigstoreCosignBundle`, `SI-04@v2`, `S30@v2`).
pub const SIGSTORE_ACCEPTED_BUNDLE_FORM: SignedArtifactBundleFormDescriptor =
    SignedArtifactBundleFormDescriptor::SigstoreCosignBundle;

/// Static provenance form accepted by Sigstore (`ArtifactProvenanceFormDescriptor::TransparencyLogAttestation`, `XA-08@v2`, `S30@v2`).
pub const SIGSTORE_ACCEPTED_PROVENANCE_FORM: ArtifactProvenanceFormDescriptor =
    ArtifactProvenanceFormDescriptor::TransparencyLogAttestation;

/// Static inner-family selection policy for leaf Sigstore verifier (`ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies`, `S30@v2`).
pub const SIGSTORE_INNER_SELECTION_POLICY: ArtifactVerifierInnerSelectionPolicy =
    ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies;

/// Static side-effect declaration for pre-execution Sigstore verification (`ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck`, `SI-04@v2`, `S30@v2`).
pub const SIGSTORE_SIDE_EFFECT_DECLARATION: ArtifactVerifierSideEffectDeclaration =
    ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck;

/// Validated constructor parameters pairing already-admitted [`SigstoreVerifierSettings`] for [`SigstoreVerifierDeclaration::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSigstoreDeclarationParams {
    /// Already-validated Sigstore verifier settings from [`crate::settings`].
    pub settings: SigstoreVerifierSettings,
}

/// Sealed static Sigstore member declaration pairing canonical [`ArtifactVerifierDeclaration`] with validated [`SigstoreVerifierSettings`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-FROM-VALIDATED-CANONICAL-PROFILE, BRANCH-ADMITS-TARGET-OS-ALLOWED, BRANCH-ADMITS-LIFECYCLE-ACTIVE, BRANCH-REFUSES-LIFECYCLE-REVOKED
/// // Contract: SigstoreVerifierDeclaration::from_validated seals canonical Sigstore declaration with validated settings and exposes effective OS and lifecycle predicates.
/// // Arrange: shipped default SigstoreVerifierSettings wrapped in ValidatedSigstoreDeclarationParams.
/// // Act: construct SigstoreVerifierDeclaration via from_validated and query identifier, OS admission, and signer lifecycle admission.
/// // Assert: identifier is Sigstore, Linux is admitted, Active is admitted, and Revoked is refused.
/// use adapter_artifact_verifier_sigstore::declaration::{
///     SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration, ValidatedSigstoreDeclarationParams,
/// };
/// use adapter_artifact_verifier_sigstore::settings::SigstoreVerifierSettings;
/// use artifact_verifier_port::declaration::{ArtifactTargetOs, SigningKeyLifecycleState};
///
/// // Arrange
/// let params = ValidatedSigstoreDeclarationParams {
///     settings: SigstoreVerifierSettings::shipped_defaults(),
/// };
///
/// // Act
/// let declaration = SigstoreVerifierDeclaration::from_validated(params);
/// let linux_admitted = declaration.admits_target_os(ArtifactTargetOs::Linux);
/// let active_admitted = declaration.admits_signer_lifecycle(SigningKeyLifecycleState::Active);
/// let revoked_admitted = declaration.admits_signer_lifecycle(SigningKeyLifecycleState::Revoked);
///
/// // Assert
/// assert_eq!(declaration.identifier(), SIGSTORE_VERIFIER_IDENTIFIER);
/// assert!(linux_admitted);
/// assert!(active_admitted);
/// assert!(!revoked_admitted);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigstoreVerifierDeclaration {
    pub(super) declaration: ArtifactVerifierDeclaration,
    pub(super) settings: SigstoreVerifierSettings,
}

/// Fieldless collaborator slot for [`super::sigstore_verifier_declaration`] under `ZeroInnerFamilies`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigstoreVerifierDeclarationDeps {}

/// Fieldless parameter slot for [`super::sigstore_verifier_declaration`]; validated settings enter exclusively via [`SigstoreVerifierDeclarationPayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigstoreVerifierDeclarationParams {}

/// Validated payload slot carrying already-admitted [`SigstoreVerifierSettings`] into [`super::sigstore_verifier_declaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigstoreVerifierDeclarationPayload {
    /// Already-validated Sigstore verifier settings from [`crate::settings`].
    pub settings: SigstoreVerifierSettings,
}

/// Infallible return alias for [`super::sigstore_verifier_declaration`].
pub type SigstoreVerifierDeclarationReturn = SigstoreVerifierDeclaration;

/// Function pointer alias matching [`super::sigstore_verifier_declaration`].
pub type SigstoreVerifierDeclarationFn = fn(
    &SigstoreVerifierDeclarationDeps,
    SigstoreVerifierDeclarationParams,
    SigstoreVerifierDeclarationPayload,
) -> SigstoreVerifierDeclarationReturn;
