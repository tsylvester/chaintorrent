//! Static `ArtifactVerifierDeclaration` and validated settings-bound member declaration for Apple Developer ID and stapled notarization (`ArtifactVerifierIdentifier::AppleNotarization`, macOS-only, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`artifact_verifier_port::declaration`].
//!
//! This folder of `adapter-artifact-verifier-apple-notarization` owns the concrete-independent pre-fold declaration surface for `ArtifactVerifierIdentifier::AppleNotarization`, pairing the canonical static `ArtifactVerifierDeclaration` from [`artifact_verifier_port::declaration`] with already-validated `AppleNotarizationVerifierSettings` from [`crate::settings`] so composition roots and the pre-run fold verify macOS-only platform compatibility (`IC-02`), pre-execution digest and byte-ceiling posture (`SI-04@v2`), active and historical-rotated signing-key lifecycle posture with unconditional revocation refusal (`XA-08@v2`), and bounded Apple Developer ID notarization form descriptors (`S30@v2`) without constructing a runtime adapter or introducing unreachable error paths.
//! All production types and functions in this folder omit `Default`, `Arc`, `Rc`, `tracing`, and `unsafe` and perform zero process-boundary or inner-family calls, delegating infallibly to `ArtifactVerifierDeclaration::from_profile` because settings invariants are already enforced on admission by [`crate::settings`].
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types:
//! - Static compile-time declaration constants binding the Apple Notarization adapter profile to a single source of truth (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`):
//!   - `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER: ArtifactVerifierIdentifier` (`BOUND_VERIFIER_IDENTIFIER` from [`crate::settings`], `ArtifactVerifierIdentifier::AppleNotarization`).
//!   - `APPLE_NOTARIZATION_TARGET_OS: ArtifactTargetOs` (`BOUND_TARGET_OS` from [`crate::settings`], `ArtifactTargetOs::Macos`).
//!   - `APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM: SignedArtifactBundleFormDescriptor` (`BOUND_SIGNED_BUNDLE_FORM` from [`crate::settings`], `SignedArtifactBundleFormDescriptor::AppleNotarizedTicket`).
//!   - `APPLE_NOTARIZATION_PROVENANCE_FORM: ArtifactProvenanceFormDescriptor` (`BOUND_PROVENANCE_FORM` from [`crate::settings`], `ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt`).
//!   - `APPLE_NOTARIZATION_INNER_SELECTION_POLICY: ArtifactVerifierInnerSelectionPolicy` (`ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies` from [`artifact_verifier_port::declaration`]).
//!   - `APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION: ArtifactVerifierSideEffectDeclaration` (`ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck` from [`artifact_verifier_port::declaration`], carrying stateless idempotent repetition over `ExecutionStageIdempotencyKey` and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`] and zero irreversible side effects).
//!   - `APPLE_NOTARIZATION_OUTPUT_INHERITANCE: VerifiedAttestationSlotInheritance` (`VerifiedAttestationSlotInheritance::canonical()` from [`artifact_verifier_port::declaration`]).
//!   - Rationale: binding verifier identity, macOS-only target OS, Apple notarization bundle and stapled-receipt form descriptors, zero inner-family selections, non-irreversible side-effect posture, and canonical output inheritance as compile-time constants prevents drift between static pre-fold declarations, member error diagnostics, and runtime adapter checks while eliminating fallible declaration construction.
//! - Owned validated member-declaration value object (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//!   - `AppleNotarizationMemberDeclarationParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying `pub settings: AppleNotarizationVerifierSettings` from [`crate::settings`].
//!   - `AppleNotarizationMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`), holding private `declaration: ArtifactVerifierDeclaration` and private `settings: AppleNotarizationVerifierSettings`:
//!     - Static canonical declaration producer `pub fn canonical_declaration() -> ArtifactVerifierDeclaration` delegating infallibly to `ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams { identifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER })` from [`artifact_verifier_port::declaration`].
//!     - The canonical profile binds `accepted_bundle_forms` strictly to `{ AppleNotarizedTicket }`, `accepted_provenance_forms` strictly to `{ StapledNotarizationReceipt }`, `accepted_target_oses` strictly to `{ Macos }`, `accepted_target_architectures` to `ArtifactTargetArchitecture::ALL` (`X86_64`, `Aarch64`), `accepted_artifact_roles` to `NativeArtifactRole::ALL`, and `accepted_update_channels` to `ArtifactUpdateChannel::ALL`.
//!     - It binds `accepted_compatibility_suite_forms` to `CompatibilitySuiteIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`], `accepted_signer_commitment_forms` to `HandshakeKeyCommitmentFormDescriptor::ALL` and `accepted_rotation_anchor_forms` to `PqKeyCommitmentFormDescriptor::ALL` from [`protocol_products::key_commitment`], and `accepted_single_use_payload_kinds` to `SingleUsePayloadKind::ALL` from [`boundary_wrappers::single_use_wrapper`] (covering form-descriptor-only `SecretWrapper` verification secrets from [`boundary_wrappers::secret_wrapper`] and public presence nonces).
//!     - It binds `emitted_attestation_forms` to `VerifiedArtifactAttestationFormDescriptor::ALL`, `output_inheritance` to `APPLE_NOTARIZATION_OUTPUT_INHERITANCE`, `required_cross_slot_relations` to `ArtifactVerifierCrossSlotRelation::ALL`, `inner_selection_policy` to `APPLE_NOTARIZATION_INNER_SELECTION_POLICY`, and `side_effect_declaration` to `APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION`.
//!     - Infallible validated constructor `pub fn from_validated_settings(params: AppleNotarizationMemberDeclarationParams) -> Self`, invoking `Self::canonical_declaration()` and sealing the static declaration beside `params.settings` with zero redundant re-validation and zero unreachable error paths.
//!     - Read-only accessors: `pub const fn identifier(&self) -> ArtifactVerifierIdentifier`, `pub const fn target_os(&self) -> ArtifactTargetOs`, `pub const fn signed_bundle_form(&self) -> SignedArtifactBundleFormDescriptor`, `pub const fn provenance_form(&self) -> ArtifactProvenanceFormDescriptor`, `pub const fn inner_selection_policy(&self) -> ArtifactVerifierInnerSelectionPolicy`, `pub const fn side_effect_declaration(&self) -> ArtifactVerifierSideEffectDeclaration`, `pub fn declaration(&self) -> &ArtifactVerifierDeclaration`, `pub fn into_declaration(self) -> ArtifactVerifierDeclaration`, and `pub fn settings(&self) -> &AppleNotarizationVerifierSettings`.
//! - Strict four-slot trusted standalone declaration entrypoint (`deps`, `params`, `payload`, returning `AppleNotarizationDeclarationReturn`):
//!   - `AppleNotarizationDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless with `pub const fn empty() -> Self` and zero production `Default` — declaration construction performs zero inner-family or process-boundary calls).
//!   - `AppleNotarizationDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless with `pub const fn empty() -> Self` and zero production `Default`).
//!   - `AppleNotarizationDeclarationPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`), carrying `pub settings: AppleNotarizationVerifierSettings`.
//!   - `AppleNotarizationDeclarationReturn` (`AppleNotarizationMemberDeclaration`, infallible because `settings` is already validated by [`crate::settings`] and `ArtifactVerifierDeclaration::from_profile` is infallible).
//!   - `AppleNotarizationDeclarationFn` (`fn(&AppleNotarizationDeclarationDeps, AppleNotarizationDeclarationParams, AppleNotarizationDeclarationPayload) -> AppleNotarizationDeclarationReturn`) and `pub fn declare_apple_notarization_verifier(deps: &AppleNotarizationDeclarationDeps, params: AppleNotarizationDeclarationParams, payload: AppleNotarizationDeclarationPayload) -> AppleNotarizationDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders reusing `build_apple_notarization_verifier_settings` from [`crate::settings`]: `AppleNotarizationDeclarationDepsOverrides`, `build_apple_notarization_declaration_deps`, `AppleNotarizationDeclarationParamsOverrides`, `build_apple_notarization_declaration_params`, `AppleNotarizationDeclarationPayloadOverrides`, `build_apple_notarization_declaration_payload`, `AppleNotarizationMemberDeclarationParamsOverrides`, `build_apple_notarization_member_declaration_params`, `AppleNotarizationMemberDeclarationOverrides`, and `build_apple_notarization_member_declaration`.
//!   - Standalone function mock `mock_declare_apple_notarization_verifier` implementing the `AppleNotarizationDeclarationFn` contract.
//!
//! Branches (`AppleNotarizationMemberDeclaration::canonical_declaration`):
//! - `BRANCH-CANONICAL-DECLARATION`: Condition: caller requests the static `ArtifactVerifierDeclaration` for `ArtifactVerifierIdentifier::AppleNotarization`.
//!   Decision: delegates infallibly to `ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams { identifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER })`, binding `AppleNotarizedTicket`, `StapledNotarizationReceipt`, macOS-only `ArtifactTargetOs::Macos`, `ArtifactTargetArchitecture::ALL`, `NativeArtifactRole::ALL`, `ArtifactUpdateChannel::ALL`, `CompatibilitySuiteIdFormDescriptor::ALL`, `HandshakeKeyCommitmentFormDescriptor::ALL`, `PqKeyCommitmentFormDescriptor::ALL`, `SingleUsePayloadKind::ALL`, and `VerifiedArtifactAttestationFormDescriptor::ALL` alongside `VerifiedAttestationSlotInheritance::canonical()`, `ArtifactVerifierCrossSlotRelation::ALL`, `ZeroInnerFamilies`, and `NonIrreversiblePreExecutionCheck` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `ArtifactVerifierDeclaration::from_profile` from [`artifact_verifier_port::declaration`].
//!   Outcome: returns `ArtifactVerifierDeclaration` bound exclusively to `ArtifactVerifierIdentifier::AppleNotarization` and `ArtifactTargetOs::Macos`.
//!
//! Branches (`AppleNotarizationMemberDeclaration::from_validated_settings` and accessors):
//! - `BRANCH-MEMBER-DECLARATION-FROM-VALIDATED-SETTINGS`: Condition: caller supplies already-validated `AppleNotarizationVerifierSettings` in `AppleNotarizationMemberDeclarationParams`.
//!   Decision: builds the static `ArtifactVerifierDeclaration` via `AppleNotarizationMemberDeclaration::canonical_declaration()` and pairs it with `params.settings` with zero re-validation and zero unreachable error paths (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AppleNotarizationMemberDeclaration::canonical_declaration`.
//!   Outcome: returns `AppleNotarizationMemberDeclaration` whose accessors return `APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`, `APPLE_NOTARIZATION_TARGET_OS`, `APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM`, `APPLE_NOTARIZATION_PROVENANCE_FORM`, `APPLE_NOTARIZATION_INNER_SELECTION_POLICY`, `APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION`, the canonical `ArtifactVerifierDeclaration`, and the handed `AppleNotarizationVerifierSettings` unchanged.
//!
//! Branches (`declare_apple_notarization_verifier`):
//! - `BRANCH-DECLARE-APPLE-NOTARIZATION-VERIFIER`: Condition: caller invokes the four-slot entrypoint with fieldless `AppleNotarizationDeclarationDeps`, fieldless `AppleNotarizationDeclarationParams`, and `AppleNotarizationDeclarationPayload { settings }`.
//!   Decision: delegates infallibly to `AppleNotarizationMemberDeclaration::from_validated_settings(AppleNotarizationMemberDeclarationParams { settings: payload.settings })` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AppleNotarizationMemberDeclaration::from_validated_settings`.
//!   Outcome: returns `AppleNotarizationMemberDeclaration` carrying the static macOS-only `ArtifactVerifierDeclaration` (`ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`) paired with `payload.settings`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierDeclaration,
    ArtifactVerifierIdentifier, ArtifactVerifierInnerSelectionPolicy,
    ArtifactVerifierSideEffectDeclaration, CanonicalMemberDeclarationParams,
    SignedArtifactBundleFormDescriptor,
};

use crate::settings::AppleNotarizationVerifierSettings;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

impl AppleNotarizationDeclarationDeps {
    /// Constructs the fieldless dependencies slot for [`declare_apple_notarization_verifier`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl AppleNotarizationDeclarationParams {
    /// Constructs the fieldless parameters slot for [`declare_apple_notarization_verifier`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl AppleNotarizationMemberDeclaration {
    /// Produces the canonical static [`ArtifactVerifierDeclaration`] for [`ArtifactVerifierIdentifier::AppleNotarization`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CANONICAL-DECLARATION
    /// // Contract: canonical_declaration returns the static macOS-only Apple Notarization declaration with zero inner families and non-irreversible side effects.
    /// // Arrange: none (pure static profile lookup).
    /// // Act: call AppleNotarizationMemberDeclaration::canonical_declaration().
    /// // Assert: identifier is AppleNotarization, accepted_target_oses contains only Macos, and inner/side-effect policies match constants.
    /// use adapter_artifact_verifier_apple_notarization::declaration::{
    ///     APPLE_NOTARIZATION_INNER_SELECTION_POLICY, APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION,
    ///     APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
    ///     AppleNotarizationMemberDeclaration,
    /// };
    /// use artifact_verifier_port::declaration::ArtifactTargetOs;
    ///
    /// // Arrange
    ///
    /// // Act
    /// let declaration = AppleNotarizationMemberDeclaration::canonical_declaration();
    ///
    /// // Assert
    /// assert_eq!(declaration.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
    /// assert!(declaration.accepted_target_oses().contains(&APPLE_NOTARIZATION_TARGET_OS));
    /// assert!(!declaration.accepted_target_oses().contains(&ArtifactTargetOs::Linux));
    /// assert!(!declaration.accepted_target_oses().contains(&ArtifactTargetOs::Windows));
    /// assert_eq!(declaration.inner_selection_policy(), APPLE_NOTARIZATION_INNER_SELECTION_POLICY);
    /// assert_eq!(declaration.side_effect_declaration(), APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION);
    /// ```
    #[must_use]
    pub fn canonical_declaration() -> ArtifactVerifierDeclaration {
        ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams {
            identifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
        })
    }

    /// Infallibly seals the canonical static [`ArtifactVerifierDeclaration`] beside already-validated [`AppleNotarizationVerifierSettings`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-MEMBER-DECLARATION-FROM-VALIDATED-SETTINGS
    /// // Contract: from_validated_settings pairs the canonical static declaration with validated settings unchanged.
    /// // Arrange: shipped fail-closed AppleNotarizationVerifierSettings inside AppleNotarizationMemberDeclarationParams.
    /// // Act: call AppleNotarizationMemberDeclaration::from_validated_settings.
    /// // Assert: accessors report AppleNotarization, Macos, AppleNotarizedTicket, StapledNotarizationReceipt, and the handed settings unchanged.
    /// use adapter_artifact_verifier_apple_notarization::declaration::{
    ///     APPLE_NOTARIZATION_PROVENANCE_FORM, APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
    ///     APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
    ///     AppleNotarizationMemberDeclaration, AppleNotarizationMemberDeclarationParams,
    /// };
    /// use adapter_artifact_verifier_apple_notarization::settings::AppleNotarizationVerifierSettings;
    ///
    /// // Arrange
    /// let settings = AppleNotarizationVerifierSettings::shipped_defaults();
    /// let params = AppleNotarizationMemberDeclarationParams {
    ///     settings: settings.clone(),
    /// };
    ///
    /// // Act
    /// let member_decl = AppleNotarizationMemberDeclaration::from_validated_settings(params);
    ///
    /// // Assert
    /// assert_eq!(member_decl.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
    /// assert_eq!(member_decl.target_os(), APPLE_NOTARIZATION_TARGET_OS);
    /// assert_eq!(member_decl.signed_bundle_form(), APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM);
    /// assert_eq!(member_decl.provenance_form(), APPLE_NOTARIZATION_PROVENANCE_FORM);
    /// assert_eq!(member_decl.settings(), &settings);
    /// ```
    #[must_use]
    pub fn from_validated_settings(params: AppleNotarizationMemberDeclarationParams) -> Self {
        Self {
            declaration: Self::canonical_declaration(),
            settings: params.settings,
        }
    }

    /// Closed verifier member identifier bound to [`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`].
    #[must_use]
    pub const fn identifier(&self) -> ArtifactVerifierIdentifier {
        self.declaration.identifier()
    }

    /// MacOS-only target operating system bound to [`APPLE_NOTARIZATION_TARGET_OS`].
    #[must_use]
    pub const fn target_os(&self) -> ArtifactTargetOs {
        APPLE_NOTARIZATION_TARGET_OS
    }

    /// Signed-artifact bundle form descriptor bound to [`APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM`].
    #[must_use]
    pub const fn signed_bundle_form(&self) -> SignedArtifactBundleFormDescriptor {
        APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM
    }

    /// Provenance form descriptor bound to [`APPLE_NOTARIZATION_PROVENANCE_FORM`].
    #[must_use]
    pub const fn provenance_form(&self) -> ArtifactProvenanceFormDescriptor {
        APPLE_NOTARIZATION_PROVENANCE_FORM
    }

    /// Leaf inner-family selection policy bound to [`APPLE_NOTARIZATION_INNER_SELECTION_POLICY`].
    #[must_use]
    pub const fn inner_selection_policy(&self) -> ArtifactVerifierInnerSelectionPolicy {
        self.declaration.inner_selection_policy()
    }

    /// Pre-execution side-effect declaration bound to [`APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION`].
    #[must_use]
    pub const fn side_effect_declaration(&self) -> ArtifactVerifierSideEffectDeclaration {
        self.declaration.side_effect_declaration()
    }

    /// Read-only borrow of the canonical static [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &ArtifactVerifierDeclaration {
        &self.declaration
    }

    /// Consumes this member declaration and returns the owned canonical [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub fn into_declaration(self) -> ArtifactVerifierDeclaration {
        self.declaration
    }

    /// Read-only borrow of the validated [`AppleNotarizationVerifierSettings`] paired with this declaration.
    #[must_use]
    pub const fn settings(&self) -> &AppleNotarizationVerifierSettings {
        &self.settings
    }
}

/// Strict four-slot trusted standalone declaration entrypoint pairing the canonical static Apple Notarization declaration with already-validated settings (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-DECLARE-APPLE-NOTARIZATION-VERIFIER
/// // Contract: declare_apple_notarization_verifier delegates infallibly to AppleNotarizationMemberDeclaration::from_validated_settings.
/// // Arrange: fieldless deps and params constructed via empty(), plus shipped fail-closed settings in payload.
/// // Act: invoke declare_apple_notarization_verifier(&deps, params, payload).
/// // Assert: returns AppleNotarizationMemberDeclaration bound to AppleNotarization, Macos, and the handed settings.
/// use adapter_artifact_verifier_apple_notarization::declaration::{
///     APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
///     AppleNotarizationDeclarationDeps, AppleNotarizationDeclarationParams,
///     AppleNotarizationDeclarationPayload, declare_apple_notarization_verifier,
/// };
/// use adapter_artifact_verifier_apple_notarization::settings::AppleNotarizationVerifierSettings;
///
/// // Arrange
/// let deps = AppleNotarizationDeclarationDeps::empty();
/// let params = AppleNotarizationDeclarationParams::empty();
/// let settings = AppleNotarizationVerifierSettings::shipped_defaults();
/// let payload = AppleNotarizationDeclarationPayload {
///     settings: settings.clone(),
/// };
///
/// // Act
/// let member_decl = declare_apple_notarization_verifier(&deps, params, payload);
///
/// // Assert
/// assert_eq!(member_decl.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
/// assert_eq!(member_decl.target_os(), APPLE_NOTARIZATION_TARGET_OS);
/// assert_eq!(member_decl.settings(), &settings);
/// ```
#[must_use]
pub fn declare_apple_notarization_verifier(
    _deps: &AppleNotarizationDeclarationDeps,
    _params: AppleNotarizationDeclarationParams,
    payload: AppleNotarizationDeclarationPayload,
) -> AppleNotarizationDeclarationReturn {
    AppleNotarizationMemberDeclaration::from_validated_settings(
        AppleNotarizationMemberDeclarationParams {
            settings: payload.settings,
        },
    )
}
