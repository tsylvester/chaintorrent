//! Static Windows-only Microsoft Authenticode `ArtifactVerifierDeclaration` (`AuthenticodeSignedBinary`, `TimestampedCounterSignature`, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`) and settings-bound declaration policy over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`artifact_verifier_port::declaration`].
//!
//! This folder sits directly above [`crate::settings`] inside `adapter-artifact-verifier-authenticode` with zero Win32 `WinVerifyTrust` handles, PKCS#7 vendor types, runtime I/O, `tracing`, `Arc`/`Rc`, `Default`, or `unsafe` code.
//! It exposes the canonical static `ArtifactVerifierDeclaration` for `ArtifactVerifierIdentifier::Authenticode` (Windows-only, `SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary`, `ArtifactProvenanceFormDescriptor::TimestampedCounterSignature`, `VerifiedAttestationSlotInheritance::canonical()`, `ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies`, and `ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck`) alongside the infallibly constructed settings-bound `AuthenticodeVerifierDeclaration` binding already-validated `AuthenticodeVerifierSettings` from [`crate::settings`] and enforcing operator-narrowed Windows target architectures, artifact roles, update channels, payload ceilings, and trusted-signer limits against `ArtifactVerifierPlanParams`.
//! Because `AuthenticodeVerifierSettings` has already validated non-empty allowlists and protocol-bounded ceilings ahead of this folder, declaration construction delegates infallibly through `AuthenticodeVerifierDeclaration::from_validated` and `ArtifactVerifierDeclaration::from_profile` with zero unreachable error paths.
//! `ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck` binds `ArtifactVerifierCrashRepetition::StatelessIdempotentVerification` over stage execution keys from [`boundary_wrappers::idempotency_primitives`] and admits `SingleUsePayloadKind::ALL` (including secret-backed `SecretWrapper` verification tickets from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]), `CompatibilitySuiteIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`], and `HandshakeKeyCommitmentFormDescriptor::ALL` and `PqKeyCommitmentFormDescriptor::ALL` from [`protocol_products::key_commitment`].
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types:
//! - Fixed static Authenticode declaration constants aligned with [`crate::settings`] and [`artifact_verifier_port::declaration`]:
//!   - `AUTHENTICODE_INNER_SELECTION_POLICY: ArtifactVerifierInnerSelectionPolicy = ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies` — declares zero inner family calls for pre-execution Authenticode verification (`S30@v2`).
//!   - `AUTHENTICODE_SIDE_EFFECT_DECLARATION: ArtifactVerifierSideEffectDeclaration = ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck` — declares `performs_irreversible_effect() == false`, `crash_repetition() == ArtifactVerifierCrashRepetition::StatelessIdempotentVerification`, `can_raise_post_admission_refusal() == true`, and `refusal_can_follow_own_effect() == false` (`SI-04@v2`).
//!   - `AUTHENTICODE_OUTPUT_INHERITANCE: VerifiedAttestationSlotInheritance = VerifiedAttestationSlotInheritance::canonical()` — binds `(SignedBundle, ProvenanceBundle, SignerKeyCommitment, CompatibilitySuite)` output-slot inheritance for pre-run DAG fold provenance tracking.
//! - Secret-free uniquely owned plan-policy violation error `AuthenticodeDeclarationPolicyViolation` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw untrusted text or secret bytes) and explicit return alias `AuthenticodePlanParamsCheckReturn = Result<(), AuthenticodeDeclarationPolicyViolation>`:
//!   - `TargetOsNotWindows { target_os: ArtifactTargetOs }` — `plan_params.target_os()` is `Linux` or `Macos` instead of `ArtifactTargetOs::Windows` (`IC-02`, `S30@v2`).
//!   - `TargetArchitectureNotAllowed { target_arch: ArtifactTargetArchitecture }` — `plan_params.target_arch()` is absent from `settings.allowed_target_architectures()` (`IC-02`).
//!   - `ArtifactRoleNotAllowed { artifact_role: NativeArtifactRole }` — `plan_params.expected_artifact_role()` is absent from `settings.allowed_artifact_roles()` (`SI-04@v2`, `IC-02`).
//!   - `UpdateChannelNotAllowed { update_channel: ArtifactUpdateChannel }` — `plan_params.required_update_channel()` is absent from `settings.allowed_update_channels()` (`XA-08@v2`).
//!   - `ArtifactByteCeilingExceedsSettings { plan_max_bytes: u64, settings_max_bytes: u64 }` — `plan_params.max_artifact_bytes() > settings.max_artifact_bytes()` (`SI-04@v2`).
//!   - `SignatureBundleByteCeilingExceedsSettings { plan_max_bytes: usize, settings_max_bytes: usize }` — `plan_params.max_signature_bundle_bytes() > settings.max_signature_bundle_bytes()` (`SI-04@v2`).
//!   - `ProvenancePayloadByteCeilingExceedsSettings { plan_max_bytes: usize, settings_max_bytes: usize }` — `plan_params.max_provenance_payload_bytes() > settings.max_provenance_payload_bytes()` (`SI-04@v2`, `XA-08@v2`).
//!   - `TrustedSignerCountExceedsSettings { plan_signer_count: usize, settings_max_signers: usize }` — `plan_params.trusted_signers().len() > settings.max_trusted_signer_keys()` (`XA-08@v2`).
//! - Infallibly constructed settings-bound declaration product `AuthenticodeVerifierDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`, private validated fields):
//!   - Holds `port_declaration: ArtifactVerifierDeclaration`, `settings: AuthenticodeVerifierSettings`, and deterministic non-empty `emitted_attestation_forms: BTreeSet<VerifiedArtifactAttestationFormDescriptor>` derived from `settings.allowed_artifact_roles()` via `VerifiedArtifactAttestationFormDescriptor::for_artifact_role`.
//!   - Static canonical port declaration helper `AuthenticodeVerifierDeclaration::canonical_port_declaration() -> ArtifactVerifierDeclaration` delegating infallibly to `ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams { identifier: AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER })`.
//!   - Infallible constructor `AuthenticodeVerifierDeclaration::from_validated(settings: AuthenticodeVerifierSettings) -> Self` sealing `canonical_port_declaration()`, `settings`, and derived `emitted_attestation_forms` with zero fallible checks and zero unreachable error paths.
//!   - Read-only accessors for identity and fixed posture: `port_declaration(&self) -> &ArtifactVerifierDeclaration`, `settings(&self) -> &AuthenticodeVerifierSettings`, `member_id(&self) -> ArtifactVerifierIdentifier`, `target_os(&self) -> ArtifactTargetOs`, `bundle_form(&self) -> SignedArtifactBundleFormDescriptor`, `provenance_form(&self) -> ArtifactProvenanceFormDescriptor`, `inner_selection_policy(&self) -> ArtifactVerifierInnerSelectionPolicy`, `side_effect_declaration(&self) -> ArtifactVerifierSideEffectDeclaration`, `output_inheritance(&self) -> VerifiedAttestationSlotInheritance`, and `revocation_check_mode(&self) -> AuthenticodeRevocationCheckMode`.
//!   - Read-only accessors for accepted and emitted sets: `accepted_target_architectures(&self) -> &BTreeSet<ArtifactTargetArchitecture>`, `accepted_artifact_roles(&self) -> &BTreeSet<NativeArtifactRole>`, `accepted_update_channels(&self) -> &BTreeSet<ArtifactUpdateChannel>`, `emitted_attestation_forms(&self) -> &BTreeSet<VerifiedArtifactAttestationFormDescriptor>`, `accepted_compatibility_suite_forms(&self) -> &BTreeSet<CompatibilitySuiteIdFormDescriptor>`, `accepted_signer_commitment_forms(&self) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor>`, `accepted_rotation_anchor_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor>`, `accepted_single_use_payload_kinds(&self) -> &BTreeSet<SingleUsePayloadKind>`, and `required_cross_slot_relations(&self) -> &BTreeSet<ArtifactVerifierCrossSlotRelation>`.
//!   - Deterministic plan-policy conformance check `check_plan_params(&self, plan_params: &ArtifactVerifierPlanParams) -> AuthenticodePlanParamsCheckReturn`.
//! - Primary standalone four-slot trusted function (`DeclareAuthenticodeVerifierDeps {}`, `DeclareAuthenticodeVerifierParams {}`, `DeclareAuthenticodeVerifierPayload { pub settings: AuthenticodeVerifierSettings }`, `DeclareAuthenticodeVerifierReturn = AuthenticodeVerifierDeclaration`, `DeclareAuthenticodeVerifierFn = fn(&DeclareAuthenticodeVerifierDeps, DeclareAuthenticodeVerifierParams, DeclareAuthenticodeVerifierPayload) -> DeclareAuthenticodeVerifierReturn`):
//!   - `declare_authenticode_verifier(deps: &DeclareAuthenticodeVerifierDeps, params: DeclareAuthenticodeVerifierParams, payload: DeclareAuthenticodeVerifierPayload) -> DeclareAuthenticodeVerifierReturn` delegates infallibly to `AuthenticodeVerifierDeclaration::from_validated(payload.settings)`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders (`src/declaration/mock.rs`, zero enum builders on closed sets, zero `Default` bounds):
//!   - Owned-object `Overrides` structs and `build_*` builders for `DeclareAuthenticodeVerifierPayload` (`DeclareAuthenticodeVerifierPayloadOverrides`, `build_declare_authenticode_verifier_payload`) and `AuthenticodeVerifierDeclaration` (`AuthenticodeVerifierDeclarationOverrides`, `build_authenticode_verifier_declaration`) reusing `build_authenticode_verifier_settings` from [`crate::settings`], plus standalone function mock `mock_declare_authenticode_verifier`.
//! - Implementation files for this unit include `src/declaration/interface.rs`, `src/declaration/mock.rs`, `src/declaration/test.rs`, and `src/declaration/mod.rs`.
//!
//! Branches (`AuthenticodeVerifierDeclaration::canonical_port_declaration`, `AuthenticodeVerifierDeclaration::from_validated`, `declare_authenticode_verifier`, and read-only accessors):
//! - `BRANCH-CANONICAL-PORT-DECLARATION`: Condition: `AuthenticodeVerifierDeclaration::canonical_port_declaration()` is called.
//!   Decision: delegates infallibly to `ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams { identifier: AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER })`, binding `ArtifactVerifierIdentifier::Authenticode`, `{AuthenticodeSignedBinary}`, `{TimestampedCounterSignature}`, `{Windows}`, `CompatibilitySuiteIdFormDescriptor::ALL`, `HandshakeKeyCommitmentFormDescriptor::ALL`, `PqKeyCommitmentFormDescriptor::ALL`, `SingleUsePayloadKind::ALL`, `VerifiedAttestationSlotInheritance::canonical()`, `ArtifactVerifierCrossSlotRelation::ALL`, `ZeroInnerFamilies`, and `NonIrreversiblePreExecutionCheck` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `ArtifactVerifierDeclaration::from_profile` from [`artifact_verifier_port::declaration`].
//!   Outcome: returns `ArtifactVerifierDeclaration` infallibly with zero panics and zero error paths.
//! - `BRANCH-FROM-VALIDATED-INSTALL-ROLES-ONLY`: Condition: `AuthenticodeVerifierDeclaration::from_validated(settings)` (or `declare_authenticode_verifier`) receives validated `AuthenticodeVerifierSettings` whose `allowed_artifact_roles()` contains only `StandaloneExecutable` and/or `SystemInstaller` (excluding `AtomicUpdatePackage`).
//!   Decision: obtains `port_declaration` infallibly via `AuthenticodeVerifierDeclaration::canonical_port_declaration()` and maps each admitted role through `VerifiedArtifactAttestationFormDescriptor::for_artifact_role`, narrowing `emitted_attestation_forms` strictly to `{FreshInstallActivation}` (`SI-04@v2`, `IC-02`).
//!   Dependency: `AuthenticodeVerifierDeclaration::canonical_port_declaration` and `VerifiedArtifactAttestationFormDescriptor::for_artifact_role` from [`artifact_verifier_port::declaration`].
//!   Outcome: returns `AuthenticodeVerifierDeclaration` with `emitted_attestation_forms() == {FreshInstallActivation}` and all read-only accessors reflecting `settings` and fixed Authenticode posture.
//! - `BRANCH-FROM-VALIDATED-UPGRADE-ROLE-ONLY`: Condition: `AuthenticodeVerifierDeclaration::from_validated(settings)` (or `declare_authenticode_verifier`) receives validated `AuthenticodeVerifierSettings` whose `allowed_artifact_roles()` contains only `AtomicUpdatePackage`.
//!   Decision: obtains `port_declaration` infallibly via `AuthenticodeVerifierDeclaration::canonical_port_declaration()` and maps `AtomicUpdatePackage` through `VerifiedArtifactAttestationFormDescriptor::for_artifact_role`, narrowing `emitted_attestation_forms` strictly to `{AtomicUpgradeCutover}` (`SI-04@v2`, `IC-02`).
//!   Dependency: `AuthenticodeVerifierDeclaration::canonical_port_declaration` and `VerifiedArtifactAttestationFormDescriptor::for_artifact_role` from [`artifact_verifier_port::declaration`].
//!   Outcome: returns `AuthenticodeVerifierDeclaration` with `emitted_attestation_forms() == {AtomicUpgradeCutover}`.
//! - `BRANCH-FROM-VALIDATED-BOTH-INSTALL-AND-UPGRADE-ROLES`: Condition: `AuthenticodeVerifierDeclaration::from_validated(settings)` (or `declare_authenticode_verifier`) receives validated `AuthenticodeVerifierSettings` whose `allowed_artifact_roles()` includes `AtomicUpdatePackage` alongside at least one of `StandaloneExecutable` or `SystemInstaller` (including the default `NativeArtifactRole::ALL`).
//!   Decision: obtains `port_declaration` infallibly via `AuthenticodeVerifierDeclaration::canonical_port_declaration()` and maps all admitted roles through `VerifiedArtifactAttestationFormDescriptor::for_artifact_role`, yielding `{FreshInstallActivation, AtomicUpgradeCutover}` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `AuthenticodeVerifierDeclaration::canonical_port_declaration` and `VerifiedArtifactAttestationFormDescriptor::for_artifact_role` from [`artifact_verifier_port::declaration`].
//!   Outcome: returns `AuthenticodeVerifierDeclaration` with `emitted_attestation_forms() == {FreshInstallActivation, AtomicUpgradeCutover}`.
//!
//! Branches (`AuthenticodeVerifierDeclaration::check_plan_params`):
//! - `BRANCH-CHECK-PLAN-TARGET-OS-NOT-WINDOWS`: Condition: `plan_params.target_os() != ArtifactTargetOs::Windows` (`Linux` or `Macos`).
//!   Decision: refuses non-Windows target OS fail-closed ahead of execution because Authenticode verifies Windows PE and installer binaries alone (`IC-02`, `S30@v2`).
//!   Dependency: `ArtifactVerifierPlanParams::target_os` from [`artifact_verifier_port::declaration`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows { target_os })`.
//! - `BRANCH-CHECK-PLAN-TARGET-ARCH-NOT-ALLOWED`: Condition: `plan_params.target_os() == ArtifactTargetOs::Windows` and `!self.settings.allowed_target_architectures().contains(&plan_params.target_arch())`.
//!   Decision: refuses target CPU architecture excluded by operator-narrowed `AuthenticodeVerifierSettings` (`IC-02`).
//!   Dependency: `ArtifactVerifierPlanParams::target_arch` from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings::allowed_target_architectures` from [`crate::settings`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::TargetArchitectureNotAllowed { target_arch })`.
//! - `BRANCH-CHECK-PLAN-ARTIFACT-ROLE-NOT-ALLOWED`: Condition: target OS and architecture are allowed, and `!self.settings.allowed_artifact_roles().contains(&plan_params.expected_artifact_role())`.
//!   Decision: refuses native artifact role excluded by `AuthenticodeVerifierSettings` (`SI-04@v2`, `IC-02`).
//!   Dependency: `ArtifactVerifierPlanParams::expected_artifact_role` from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings::allowed_artifact_roles` from [`crate::settings`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::ArtifactRoleNotAllowed { artifact_role })`.
//! - `BRANCH-CHECK-PLAN-UPDATE-CHANNEL-NOT-ALLOWED`: Condition: target OS, architecture, and artifact role are allowed, and `!self.settings.allowed_update_channels().contains(&plan_params.required_update_channel())`.
//!   Decision: refuses update channel excluded by `AuthenticodeVerifierSettings` (`XA-08@v2`).
//!   Dependency: `ArtifactVerifierPlanParams::required_update_channel` from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings::allowed_update_channels` from [`crate::settings`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::UpdateChannelNotAllowed { update_channel })`.
//! - `BRANCH-CHECK-PLAN-ARTIFACT-CEILING-EXCEEDS-SETTINGS`: Condition: OS, architecture, role, and channel are allowed, and `plan_params.max_artifact_bytes() > self.settings.max_artifact_bytes()`.
//!   Decision: refuses plan artifact byte ceiling looser than the admitted `AuthenticodeVerifierSettings` ceiling (`SI-04@v2`).
//!   Dependency: `ArtifactVerifierPlanParams::max_artifact_bytes` from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings::max_artifact_bytes` from [`crate::settings`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::ArtifactByteCeilingExceedsSettings { plan_max_bytes, settings_max_bytes })`.
//! - `BRANCH-CHECK-PLAN-SIGNATURE-BUNDLE-CEILING-EXCEEDS-SETTINGS`: Condition: preceding checks pass and `plan_params.max_signature_bundle_bytes() > self.settings.max_signature_bundle_bytes()`.
//!   Decision: refuses plan Authenticode PKCS#7 signature-bundle byte ceiling looser than `AuthenticodeVerifierSettings` (`SI-04@v2`).
//!   Dependency: `ArtifactVerifierPlanParams::max_signature_bundle_bytes` from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings::max_signature_bundle_bytes` from [`crate::settings`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::SignatureBundleByteCeilingExceedsSettings { plan_max_bytes, settings_max_bytes })`.
//! - `BRANCH-CHECK-PLAN-PROVENANCE-CEILING-EXCEEDS-SETTINGS`: Condition: preceding checks pass and `plan_params.max_provenance_payload_bytes() > self.settings.max_provenance_payload_bytes()`.
//!   Decision: refuses plan RFC 3161 countersignature payload byte ceiling looser than `AuthenticodeVerifierSettings` (`SI-04@v2`, `XA-08@v2`).
//!   Dependency: `ArtifactVerifierPlanParams::max_provenance_payload_bytes` from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings::max_provenance_payload_bytes` from [`crate::settings`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::ProvenancePayloadByteCeilingExceedsSettings { plan_max_bytes, settings_max_bytes })`.
//! - `BRANCH-CHECK-PLAN-TRUSTED-SIGNER-COUNT-EXCEEDS-SETTINGS`: Condition: preceding checks pass and `plan_params.trusted_signers().len() > self.settings.max_trusted_signer_keys()`.
//!   Decision: refuses plan trusted-signer map exceeding the operator-bounded Authenticode signer ceiling (`XA-08@v2`).
//!   Dependency: `ArtifactVerifierPlanParams::trusted_signers` from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings::max_trusted_signer_keys` from [`crate::settings`].
//!   Outcome: returns `Err(AuthenticodeDeclarationPolicyViolation::TrustedSignerCountExceedsSettings { plan_signer_count, settings_max_signers })`.
//! - `BRANCH-CHECK-PLAN-PARAMS-ADMITTED`: Condition: `plan_params.target_os() == ArtifactTargetOs::Windows`, `target_arch`, `expected_artifact_role`, and `required_update_channel` belong to their `AuthenticodeVerifierSettings` allowlists, all three payload byte ceilings are `<=` settings bounds, and `trusted_signers().len() <= settings.max_trusted_signer_keys()`.
//!   Decision: admits `plan_params` against the settings-bound Authenticode declaration (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `ArtifactVerifierPlanParams` getters from [`artifact_verifier_port::declaration`] and `AuthenticodeVerifierSettings` getters from [`crate::settings`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`AuthenticodeDeclarationPolicyViolation::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-POLICY-VIOLATION-DISPLAY-AND-SOURCE`: Condition: any closed `AuthenticodeDeclarationPolicyViolation` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` writes a secret-free diagnostic carrying canonical identifier `name()` spellings and numeric bounds alone (never raw untrusted input or secret bytes), while `source` returns `None` for every direct variant.
//!   Dependency: `ArtifactTargetOs::name`, `ArtifactTargetArchitecture::name`, `NativeArtifactRole::name`, `ArtifactUpdateChannel::name` from [`artifact_verifier_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output and returns `None` from `std::error::Error::source`.

mod error_impl;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_plan_policy;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclaration,
    ArtifactVerifierIdentifier, ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierPlanParams,
    ArtifactVerifierSideEffectDeclaration, CanonicalMemberDeclarationParams, NativeArtifactRole,
    SignedArtifactBundleFormDescriptor, VerifiedArtifactAttestationFormDescriptor,
    VerifiedAttestationSlotInheritance,
};
use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::settings::{
    AUTHENTICODE_VERIFIER_BUNDLE_FORM, AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER,
    AUTHENTICODE_VERIFIER_PROVENANCE_FORM, AUTHENTICODE_VERIFIER_TARGET_OS,
    AuthenticodeRevocationCheckMode, AuthenticodeVerifierSettings,
};

impl AuthenticodeVerifierDeclaration {
    /// Returns the canonical static Windows-only [`ArtifactVerifierDeclaration`] for `ArtifactVerifierIdentifier::Authenticode` infallibly (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CANONICAL-PORT-DECLARATION
    /// // Contract: canonical_port_declaration returns the canonical Windows-only Authenticode ArtifactVerifierDeclaration infallibly.
    /// // Arrange: no inputs required.
    /// // Act: invoke AuthenticodeVerifierDeclaration::canonical_port_declaration.
    /// // Assert: identifier is Authenticode and accepted_target_oses contains Windows alone.
    /// use std::collections::BTreeSet;
    /// use adapter_artifact_verifier_authenticode::declaration::AuthenticodeVerifierDeclaration;
    /// use artifact_verifier_port::declaration::{ArtifactTargetOs, ArtifactVerifierIdentifier};
    ///
    /// // Arrange
    /// let expected_oses = BTreeSet::from([ArtifactTargetOs::Windows]);
    ///
    /// // Act
    /// let port_decl = AuthenticodeVerifierDeclaration::canonical_port_declaration();
    ///
    /// // Assert
    /// assert_eq!(port_decl.identifier(), ArtifactVerifierIdentifier::Authenticode);
    /// assert_eq!(port_decl.accepted_target_oses(), &expected_oses);
    /// ```
    #[must_use]
    pub fn canonical_port_declaration() -> ArtifactVerifierDeclaration {
        ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams {
            identifier: AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER,
        })
    }

    /// Infallibly constructs a settings-bound [`AuthenticodeVerifierDeclaration`] from already-validated [`AuthenticodeVerifierSettings`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-FROM-VALIDATED-BOTH-INSTALL-AND-UPGRADE-ROLES
    /// // Contract: from_validated seals canonical_port_declaration, settings, and derived emitted_attestation_forms infallibly.
    /// // Arrange: validated default AuthenticodeVerifierSettings admitted from minimal v1 JSON.
    /// // Act: construct AuthenticodeVerifierDeclaration via from_validated.
    /// // Assert: declaration binds Authenticode on Windows and emits both FreshInstallActivation and AtomicUpgradeCutover.
    /// use std::collections::BTreeSet;
    /// use adapter_artifact_verifier_authenticode::declaration::AuthenticodeVerifierDeclaration;
    /// use adapter_artifact_verifier_authenticode::settings::{
    ///     AdmitAuthenticodeVerifierSettingsDeps, AdmitAuthenticodeVerifierSettingsParams,
    ///     AuthenticodeVerifierSettingsError, admit_authenticode_verifier_settings,
    /// };
    /// use artifact_verifier_port::declaration::{
    ///     ArtifactTargetOs, ArtifactVerifierIdentifier, VerifiedArtifactAttestationFormDescriptor,
    /// };
    /// use serde_json::json;
    ///
    /// // Arrange
    /// let settings = admit_authenticode_verifier_settings(
    ///     &AdmitAuthenticodeVerifierSettingsDeps {},
    ///     AdmitAuthenticodeVerifierSettingsParams {},
    ///     &json!({ "schema_version": "v1" }),
    /// )?;
    /// let expected_forms = BTreeSet::from([
    ///     VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
    ///     VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
    /// ]);
    ///
    /// // Act
    /// let decl = AuthenticodeVerifierDeclaration::from_validated(settings);
    ///
    /// // Assert
    /// assert_eq!(decl.member_id(), ArtifactVerifierIdentifier::Authenticode);
    /// assert_eq!(decl.target_os(), ArtifactTargetOs::Windows);
    /// assert_eq!(decl.emitted_attestation_forms(), &expected_forms);
    /// # Ok::<(), AuthenticodeVerifierSettingsError>(())
    /// ```
    #[must_use]
    pub fn from_validated(settings: AuthenticodeVerifierSettings) -> Self {
        let port_declaration = Self::canonical_port_declaration();
        let emitted_attestation_forms = settings
            .allowed_artifact_roles()
            .iter()
            .copied()
            .map(VerifiedArtifactAttestationFormDescriptor::for_artifact_role)
            .collect();
        Self {
            port_declaration,
            settings,
            emitted_attestation_forms,
        }
    }

    /// Returns the canonical static port-level [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub const fn port_declaration(&self) -> &ArtifactVerifierDeclaration {
        &self.port_declaration
    }

    /// Returns the validated [`AuthenticodeVerifierSettings`] bound to this declaration.
    #[must_use]
    pub const fn settings(&self) -> &AuthenticodeVerifierSettings {
        &self.settings
    }

    /// Returns the fixed member identifier (`ArtifactVerifierIdentifier::Authenticode`).
    #[must_use]
    pub const fn member_id(&self) -> ArtifactVerifierIdentifier {
        AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER
    }

    /// Returns the fixed host target OS (`ArtifactTargetOs::Windows`).
    #[must_use]
    pub const fn target_os(&self) -> ArtifactTargetOs {
        AUTHENTICODE_VERIFIER_TARGET_OS
    }

    /// Returns the fixed signed-artifact bundle form (`SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary`).
    #[must_use]
    pub const fn bundle_form(&self) -> SignedArtifactBundleFormDescriptor {
        AUTHENTICODE_VERIFIER_BUNDLE_FORM
    }

    /// Returns the fixed provenance form (`ArtifactProvenanceFormDescriptor::TimestampedCounterSignature`).
    #[must_use]
    pub const fn provenance_form(&self) -> ArtifactProvenanceFormDescriptor {
        AUTHENTICODE_VERIFIER_PROVENANCE_FORM
    }

    /// Returns the fixed inner-family selection policy (`ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies`).
    #[must_use]
    pub const fn inner_selection_policy(&self) -> ArtifactVerifierInnerSelectionPolicy {
        AUTHENTICODE_INNER_SELECTION_POLICY
    }

    /// Returns the fixed side-effect declaration (`ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck`).
    #[must_use]
    pub const fn side_effect_declaration(&self) -> ArtifactVerifierSideEffectDeclaration {
        AUTHENTICODE_SIDE_EFFECT_DECLARATION
    }

    /// Returns the fixed canonical output-slot inheritance (`VerifiedAttestationSlotInheritance::canonical()`).
    #[must_use]
    pub const fn output_inheritance(&self) -> VerifiedAttestationSlotInheritance {
        AUTHENTICODE_OUTPUT_INHERITANCE
    }

    /// Returns the configured fail-closed certificate revocation checking mode.
    #[must_use]
    pub fn revocation_check_mode(&self) -> AuthenticodeRevocationCheckMode {
        self.settings.revocation_check_mode()
    }

    /// Returns the admitted Windows target CPU architectures from bound settings.
    #[must_use]
    pub fn accepted_target_architectures(&self) -> &BTreeSet<ArtifactTargetArchitecture> {
        self.settings.allowed_target_architectures()
    }

    /// Returns the admitted native artifact roles from bound settings.
    #[must_use]
    pub fn accepted_artifact_roles(&self) -> &BTreeSet<NativeArtifactRole> {
        self.settings.allowed_artifact_roles()
    }

    /// Returns the admitted update channels from bound settings.
    #[must_use]
    pub fn accepted_update_channels(&self) -> &BTreeSet<ArtifactUpdateChannel> {
        self.settings.allowed_update_channels()
    }

    /// Returns the deterministic non-empty emitted verified-attestation forms derived from admitted artifact roles.
    #[must_use]
    pub const fn emitted_attestation_forms(
        &self,
    ) -> &BTreeSet<VerifiedArtifactAttestationFormDescriptor> {
        &self.emitted_attestation_forms
    }

    /// Returns the accepted compatibility-suite form descriptors from the canonical port declaration.
    #[must_use]
    pub fn accepted_compatibility_suite_forms(
        &self,
    ) -> &BTreeSet<CompatibilitySuiteIdFormDescriptor> {
        self.port_declaration.accepted_compatibility_suite_forms()
    }

    /// Returns the accepted signer handshake key-commitment form descriptors from the canonical port declaration.
    #[must_use]
    pub fn accepted_signer_commitment_forms(
        &self,
    ) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor> {
        self.port_declaration.accepted_signer_commitment_forms()
    }

    /// Returns the accepted post-quantum rotation-anchor form descriptors from the canonical port declaration.
    #[must_use]
    pub fn accepted_rotation_anchor_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor> {
        self.port_declaration.accepted_rotation_anchor_forms()
    }

    /// Returns the accepted single-use authorization payload kinds from the canonical port declaration.
    #[must_use]
    pub fn accepted_single_use_payload_kinds(&self) -> &BTreeSet<SingleUsePayloadKind> {
        self.port_declaration.accepted_single_use_payload_kinds()
    }

    /// Returns the required cross-slot coherence relations from the canonical port declaration.
    #[must_use]
    pub fn required_cross_slot_relations(&self) -> &BTreeSet<ArtifactVerifierCrossSlotRelation> {
        self.port_declaration.required_cross_slot_relations()
    }

    /// Checks [`ArtifactVerifierPlanParams`] fail-closed against Windows-only posture and bound settings allowlists, payload ceilings, and trusted-signer limits (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CHECK-PLAN-PARAMS-ADMITTED, BRANCH-CHECK-PLAN-TARGET-OS-NOT-WINDOWS
    /// // Contract: check_plan_params admits Windows plans within settings bounds and refuses non-Windows target OS fail-closed.
    /// // Arrange: default AuthenticodeVerifierDeclaration and Windows and Linux ArtifactVerifierPlanParams.
    /// // Act: invoke check_plan_params on both plan parameter records.
    /// // Assert: Windows plan returns Ok(()) and Linux plan returns Err(TargetOsNotWindows { target_os: Linux }).
    /// use std::collections::BTreeMap;
    /// use adapter_artifact_verifier_authenticode::declaration::{
    ///     AuthenticodeDeclarationPolicyViolation, AuthenticodeVerifierDeclaration,
    /// };
    /// use adapter_artifact_verifier_authenticode::settings::{
    ///     AdmitAuthenticodeVerifierSettingsDeps, AdmitAuthenticodeVerifierSettingsParams,
    ///     admit_authenticode_verifier_settings,
    /// };
    /// use artifact_verifier_port::declaration::{
    ///     ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ///     ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    ///     DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement,
    ///     SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec,
    ///     SingleUseTicketRequirement, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
    /// };
    /// use protocol_products::key_commitment::SignatureSchemeId;
    /// use serde_json::json;
    ///
    /// // Arrange
    /// let settings = admit_authenticode_verifier_settings(
    ///     &AdmitAuthenticodeVerifierSettingsDeps {},
    ///     AdmitAuthenticodeVerifierSettingsParams {},
    ///     &json!({ "schema_version": "v1" }),
    /// )?;
    /// let decl = AuthenticodeVerifierDeclaration::from_validated(settings);
    /// let signer = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
    ///     scheme_id: SignatureSchemeId::MlDsa87,
    ///     key_commitment: [0x11; 64],
    /// })?;
    /// let rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
    ///     spec: SignerKeyTrustRuleSpec::Active {
    ///         valid_from_unix_millis: 1_700_000_000_000,
    ///     },
    /// })?;
    /// let windows_plan = ArtifactVerifierPlanParams::try_new(
    ///     ArtifactVerifierPlanParamsConstructorParams {
    ///         target_os: ArtifactTargetOs::Windows,
    ///         target_arch: ArtifactTargetArchitecture::X86_64,
    ///         expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
    ///         required_update_channel: ArtifactUpdateChannel::Stable,
    ///         installed_version_floor: None,
    ///         downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
    ///         rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
    ///         single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
    ///         trusted_signers: BTreeMap::from([(signer, rule)]),
    ///         max_artifact_bytes: 1_048_576,
    ///         max_signature_bundle_bytes: 8_192,
    ///         max_provenance_payload_bytes: 8_192,
    ///     },
    /// )?;
    /// let linux_plan = ArtifactVerifierPlanParams::try_new(
    ///     ArtifactVerifierPlanParamsConstructorParams {
    ///         target_os: ArtifactTargetOs::Linux,
    ///         target_arch: ArtifactTargetArchitecture::X86_64,
    ///         expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
    ///         required_update_channel: ArtifactUpdateChannel::Stable,
    ///         installed_version_floor: None,
    ///         downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
    ///         rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
    ///         single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
    ///         trusted_signers: BTreeMap::from([(signer, rule)]),
    ///         max_artifact_bytes: 1_048_576,
    ///         max_signature_bundle_bytes: 8_192,
    ///         max_provenance_payload_bytes: 8_192,
    ///     },
    /// )?;
    ///
    /// // Act
    /// let windows_outcome = decl.check_plan_params(&windows_plan);
    /// let linux_outcome = decl.check_plan_params(&linux_plan);
    ///
    /// // Assert
    /// assert_eq!(windows_outcome, Ok(()));
    /// assert_eq!(
    ///     linux_outcome,
    ///     Err(AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows {
    ///         target_os: ArtifactTargetOs::Linux,
    ///     })
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn check_plan_params(
        &self,
        plan_params: &ArtifactVerifierPlanParams,
    ) -> AuthenticodePlanParamsCheckReturn {
        let target_os = plan_params.target_os();
        if target_os != ArtifactTargetOs::Windows {
            return Err(AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows { target_os });
        }

        let target_arch = plan_params.target_arch();
        if !self
            .settings
            .allowed_target_architectures()
            .contains(&target_arch)
        {
            return Err(
                AuthenticodeDeclarationPolicyViolation::TargetArchitectureNotAllowed {
                    target_arch,
                },
            );
        }

        let artifact_role = plan_params.expected_artifact_role();
        if !self
            .settings
            .allowed_artifact_roles()
            .contains(&artifact_role)
        {
            return Err(
                AuthenticodeDeclarationPolicyViolation::ArtifactRoleNotAllowed { artifact_role },
            );
        }

        let update_channel = plan_params.required_update_channel();
        if !self
            .settings
            .allowed_update_channels()
            .contains(&update_channel)
        {
            return Err(
                AuthenticodeDeclarationPolicyViolation::UpdateChannelNotAllowed { update_channel },
            );
        }

        let plan_artifact_bytes = plan_params.max_artifact_bytes();
        let settings_artifact_bytes = self.settings.max_artifact_bytes();
        if plan_artifact_bytes > settings_artifact_bytes {
            return Err(
                AuthenticodeDeclarationPolicyViolation::ArtifactByteCeilingExceedsSettings {
                    plan_max_bytes: plan_artifact_bytes,
                    settings_max_bytes: settings_artifact_bytes,
                },
            );
        }

        let plan_bundle_bytes = plan_params.max_signature_bundle_bytes();
        let settings_bundle_bytes = self.settings.max_signature_bundle_bytes();
        if plan_bundle_bytes > settings_bundle_bytes {
            return Err(
                AuthenticodeDeclarationPolicyViolation::SignatureBundleByteCeilingExceedsSettings {
                    plan_max_bytes: plan_bundle_bytes,
                    settings_max_bytes: settings_bundle_bytes,
                },
            );
        }

        let plan_provenance_bytes = plan_params.max_provenance_payload_bytes();
        let settings_provenance_bytes = self.settings.max_provenance_payload_bytes();
        if plan_provenance_bytes > settings_provenance_bytes {
            return Err(
                AuthenticodeDeclarationPolicyViolation::ProvenancePayloadByteCeilingExceedsSettings {
                    plan_max_bytes: plan_provenance_bytes,
                    settings_max_bytes: settings_provenance_bytes,
                },
            );
        }

        let plan_signer_count = plan_params.trusted_signers().len();
        let settings_max_signers = self.settings.max_trusted_signer_keys();
        if plan_signer_count > settings_max_signers {
            return Err(
                AuthenticodeDeclarationPolicyViolation::TrustedSignerCountExceedsSettings {
                    plan_signer_count,
                    settings_max_signers,
                },
            );
        }

        Ok(())
    }
}

/// Primary standalone four-slot trusted function infallibly constructing [`AuthenticodeVerifierDeclaration`] from validated [`AuthenticodeVerifierSettings`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, BRANCH-FROM-VALIDATED-UPGRADE-ROLE-ONLY
/// // Contract: declare_authenticode_verifier delegates infallibly to AuthenticodeVerifierDeclaration::from_validated and narrows emitted forms to {AtomicUpgradeCutover} for upgrade-only settings.
/// // Arrange: validated AuthenticodeVerifierSettings admitting only atomic_update_package.
/// // Act: invoke declare_authenticode_verifier with four-slot deps, params, and payload.
/// // Assert: returned declaration emits {AtomicUpgradeCutover} alone.
/// use std::collections::BTreeSet;
/// use adapter_artifact_verifier_authenticode::declaration::{
///     DeclareAuthenticodeVerifierDeps, DeclareAuthenticodeVerifierParams,
///     DeclareAuthenticodeVerifierPayload, declare_authenticode_verifier,
/// };
/// use adapter_artifact_verifier_authenticode::settings::{
///     AdmitAuthenticodeVerifierSettingsDeps, AdmitAuthenticodeVerifierSettingsParams,
///     AuthenticodeVerifierSettingsError, admit_authenticode_verifier_settings,
/// };
/// use artifact_verifier_port::declaration::VerifiedArtifactAttestationFormDescriptor;
/// use serde_json::json;
///
/// // Arrange
/// let settings = admit_authenticode_verifier_settings(
///     &AdmitAuthenticodeVerifierSettingsDeps {},
///     AdmitAuthenticodeVerifierSettingsParams {},
///     &json!({
///         "schema_version": "v1",
///         "allowed_artifact_roles": ["atomic_update_package"]
///     }),
/// )?;
/// let expected = BTreeSet::from([VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover]);
///
/// // Act
/// let declaration = declare_authenticode_verifier(
///     &DeclareAuthenticodeVerifierDeps {},
///     DeclareAuthenticodeVerifierParams {},
///     DeclareAuthenticodeVerifierPayload { settings },
/// );
///
/// // Assert
/// assert_eq!(declaration.emitted_attestation_forms(), &expected);
/// # Ok::<(), AuthenticodeVerifierSettingsError>(())
/// ```
#[must_use]
pub fn declare_authenticode_verifier(
    _deps: &DeclareAuthenticodeVerifierDeps,
    _params: DeclareAuthenticodeVerifierParams,
    payload: DeclareAuthenticodeVerifierPayload,
) -> DeclareAuthenticodeVerifierReturn {
    AuthenticodeVerifierDeclaration::from_validated(payload.settings)
}
