//! Public compile-time constants, validated member-declaration types, and four-slot declaration entrypoint signatures for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierDeclaration,
    ArtifactVerifierIdentifier, ArtifactVerifierInnerSelectionPolicy,
    ArtifactVerifierSideEffectDeclaration, SignedArtifactBundleFormDescriptor,
    VerifiedAttestationSlotInheritance,
};

use crate::settings::{
    AppleNotarizationVerifierSettings, BOUND_PROVENANCE_FORM, BOUND_SIGNED_BUNDLE_FORM,
    BOUND_TARGET_OS, BOUND_VERIFIER_IDENTIFIER,
};

/// Compile-time verifier member identifier bound to [`ArtifactVerifierIdentifier::AppleNotarization`] (`IC-02`, `S30@v2`).
pub const APPLE_NOTARIZATION_VERIFIER_IDENTIFIER: ArtifactVerifierIdentifier =
    BOUND_VERIFIER_IDENTIFIER;

/// Compile-time macOS-only target operating system bound to [`ArtifactTargetOs::Macos`] (`IC-02`).
pub const APPLE_NOTARIZATION_TARGET_OS: ArtifactTargetOs = BOUND_TARGET_OS;

/// Compile-time signed-artifact bundle form descriptor bound to [`SignedArtifactBundleFormDescriptor::AppleNotarizedTicket`] (`S30@v2`).
pub const APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM: SignedArtifactBundleFormDescriptor =
    BOUND_SIGNED_BUNDLE_FORM;

/// Compile-time provenance form descriptor bound to [`ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt`] (`S30@v2`).
pub const APPLE_NOTARIZATION_PROVENANCE_FORM: ArtifactProvenanceFormDescriptor =
    BOUND_PROVENANCE_FORM;

/// Compile-time leaf inner-family selection policy declaring zero inner families (`SI-04@v2`, `S30@v2`).
pub const APPLE_NOTARIZATION_INNER_SELECTION_POLICY: ArtifactVerifierInnerSelectionPolicy =
    ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies;

/// Compile-time side-effect declaration binding stateless idempotent pre-execution verification (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
pub const APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION: ArtifactVerifierSideEffectDeclaration =
    ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck;

/// Compile-time canonical verified-attestation slot inheritance mapping (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
pub const APPLE_NOTARIZATION_OUTPUT_INHERITANCE: VerifiedAttestationSlotInheritance =
    VerifiedAttestationSlotInheritance::canonical();

/// Parameter object carrying already-validated settings for [`AppleNotarizationMemberDeclaration::from_validated_settings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationMemberDeclarationParams {
    /// Already-validated Apple Notarization verifier settings admitted by [`crate::settings`].
    pub settings: AppleNotarizationVerifierSettings,
}

/// Owned validated pre-fold member declaration pairing the canonical static [`ArtifactVerifierDeclaration`] with validated [`AppleNotarizationVerifierSettings`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationMemberDeclaration {
    pub(super) declaration: ArtifactVerifierDeclaration,
    pub(super) settings: AppleNotarizationVerifierSettings,
}

/// Fieldless dependencies slot for [`super::declare_apple_notarization_verifier`]; performs zero process-boundary or inner-family calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppleNotarizationDeclarationDeps {}

/// Fieldless parameters slot for [`super::declare_apple_notarization_verifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppleNotarizationDeclarationParams {}

/// Payload slot carrying validated settings into [`super::declare_apple_notarization_verifier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationDeclarationPayload {
    /// Already-validated Apple Notarization verifier settings admitted by [`crate::settings`].
    pub settings: AppleNotarizationVerifierSettings,
}

/// Infallible return type of [`super::declare_apple_notarization_verifier`].
pub type AppleNotarizationDeclarationReturn = AppleNotarizationMemberDeclaration;

/// Strict four-slot standalone function pointer type for [`super::declare_apple_notarization_verifier`].
pub type AppleNotarizationDeclarationFn = fn(
    &AppleNotarizationDeclarationDeps,
    AppleNotarizationDeclarationParams,
    AppleNotarizationDeclarationPayload,
) -> AppleNotarizationDeclarationReturn;
