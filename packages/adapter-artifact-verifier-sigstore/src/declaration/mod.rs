//! Static `ArtifactVerifierDeclaration` for `ArtifactVerifierIdentifier::Sigstore` (`SigstoreCosignBundle`, `TransparencyLogAttestation`, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`artifact_verifier_port::declaration`].
//!
//! This folder of `adapter-artifact-verifier-sigstore` owns the pre-fold static member declaration for `ArtifactVerifierIdentifier::Sigstore`, pairing the canonical `ArtifactVerifierDeclaration` constructed infallibly via `ArtifactVerifierDeclaration::from_profile` from [`artifact_verifier_port::declaration`] with already-validated `SigstoreVerifierSettings` from [`crate::settings`].
//! The canonical Sigstore profile declares `SigstoreCosignBundle` and `TransparencyLogAttestation` across `Linux`, `Macos`, and `Windows` release archives, admitting `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] alongside `HandshakeKeyCommitmentFormDescriptor::ALL` and `PqKeyCommitmentFormDescriptor::ALL` from [`protocol_products::key_commitment`].
//! It admits `SingleUsePayloadKind::ALL` (`Secret` verification tickets backed by `SecretMaterialKind::VerificationSecret` from [`boundary_wrappers::secret_wrapper`] and `Public` presence nonces from [`boundary_wrappers::single_use_wrapper`]) and binds `NonIrreversiblePreExecutionCheck` (`StatelessIdempotentVerification` over `ExecutionStageIdempotencyKey` and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]) with `ZeroInnerFamilies` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!
//! Requirements:
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types (with zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//! - Static Sigstore declaration constants (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`):
//!   - `SIGSTORE_VERIFIER_IDENTIFIER: ArtifactVerifierIdentifier` (`ArtifactVerifierIdentifier::Sigstore`).
//!   - `SIGSTORE_ACCEPTED_BUNDLE_FORM: SignedArtifactBundleFormDescriptor` (`SignedArtifactBundleFormDescriptor::SigstoreCosignBundle`).
//!   - `SIGSTORE_ACCEPTED_PROVENANCE_FORM: ArtifactProvenanceFormDescriptor` (`ArtifactProvenanceFormDescriptor::TransparencyLogAttestation`).
//!   - `SIGSTORE_INNER_SELECTION_POLICY: ArtifactVerifierInnerSelectionPolicy` (`ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies`).
//!   - `SIGSTORE_SIDE_EFFECT_DECLARATION: ArtifactVerifierSideEffectDeclaration` (`ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck`).
//! - Owned validated member declaration wrapper and infallible constructor:
//!   - `ValidatedSigstoreDeclarationParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying `pub settings: SigstoreVerifierSettings` from [`crate::settings`].
//!   - `SigstoreVerifierDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`), keeping private `declaration: ArtifactVerifierDeclaration` and private `settings: SigstoreVerifierSettings`, constructed infallibly via `SigstoreVerifierDeclaration::from_validated(params: ValidatedSigstoreDeclarationParams) -> Self`.
//!   - Rationale: delegating directly to `ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams { identifier: SIGSTORE_VERIFIER_IDENTIFIER })` from already-validated `SigstoreVerifierSettings` eliminates unreachable runtime error paths and guarantees zero panics during pre-fold declaration reads.
//!   - Read-only accessors: `artifact_verifier_declaration(&self) -> &ArtifactVerifierDeclaration`, `into_artifact_verifier_declaration(self) -> ArtifactVerifierDeclaration`, `settings(&self) -> &SigstoreVerifierSettings`, `const fn identifier(&self) -> ArtifactVerifierIdentifier`, `const fn inner_selection_policy(&self) -> ArtifactVerifierInnerSelectionPolicy`, and `const fn side_effect_declaration(&self) -> ArtifactVerifierSideEffectDeclaration`.
//!   - Effective policy predicates combining the canonical Sigstore declaration with validated `SigstoreVerifierSettings`:
//!     - `admits_target_os(&self, target_os: ArtifactTargetOs) -> bool` checking membership in both `declaration.accepted_target_oses()` and `settings.allowed_target_oses()` (`IC-02`, `S30@v2`).
//!     - `admits_signer_lifecycle(&self, lifecycle_state: SigningKeyLifecycleState) -> bool` applying `settings.historical_signer_policy()` (`ValidityWindow` admitting `Active` and `RetiredHistorical`; `ActiveOnly` admitting `Active` alone) while refusing `SigningKeyLifecycleState::Revoked` unconditionally (`XA-08@v2`).
//!     - `admits_plan_bounds(&self, plan_params: &ArtifactVerifierPlanParams) -> bool` checking `admits_target_os(plan_params.target_os())`, `plan_params.trusted_signers().len() <= settings.max_trusted_signer_keys()`, `plan_params.max_artifact_bytes() <= settings.max_artifact_bytes()`, `plan_params.max_signature_bundle_bytes() <= settings.max_signature_bundle_bytes()`, and `plan_params.max_provenance_payload_bytes() <= settings.max_provenance_payload_bytes()` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//! - Primary four-slot standalone declaration function (`deps`, fieldless `params`, validated `payload`, returning `SigstoreVerifierDeclarationReturn`):
//!   - `SigstoreVerifierDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless — static declaration construction performs zero process-boundary or inner-family calls under `ZeroInnerFamilies`).
//!   - `SigstoreVerifierDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless — validated settings enter exclusively through `payload`).
//!   - `SigstoreVerifierDeclarationPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying `pub settings: SigstoreVerifierSettings`.
//!   - `SigstoreVerifierDeclarationReturn` (`SigstoreVerifierDeclaration`).
//!   - `SigstoreVerifierDeclarationFn` (`fn(&SigstoreVerifierDeclarationDeps, SigstoreVerifierDeclarationParams, SigstoreVerifierDeclarationPayload) -> SigstoreVerifierDeclarationReturn`) and `pub fn sigstore_verifier_declaration(deps: &SigstoreVerifierDeclarationDeps, params: SigstoreVerifierDeclarationParams, payload: SigstoreVerifierDeclarationPayload) -> SigstoreVerifierDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders: `ValidatedSigstoreDeclarationParamsOverrides`, `build_validated_sigstore_declaration_params`, `build_sigstore_verifier_declaration`, `SigstoreVerifierDeclarationDepsOverrides`, `build_sigstore_verifier_declaration_deps`, `SigstoreVerifierDeclarationParamsOverrides`, `build_sigstore_verifier_declaration_params`, `SigstoreVerifierDeclarationPayloadOverrides`, and `build_sigstore_verifier_declaration_payload`.
//!   - Standalone function mock `mock_sigstore_verifier_declaration` conforming to `SigstoreVerifierDeclarationFn`.
//!
//! Branches (`SigstoreVerifierDeclaration::from_validated` and accessors):
//! - `BRANCH-FROM-VALIDATED-CANONICAL-PROFILE`: Condition: `ValidatedSigstoreDeclarationParams { settings }` supplies validated `SigstoreVerifierSettings`.
//!   Decision: constructs the canonical `ArtifactVerifierDeclaration` for `SIGSTORE_VERIFIER_IDENTIFIER` (`SigstoreCosignBundle`, `TransparencyLogAttestation`, `ArtifactTargetOs::ALL`, `ArtifactTargetArchitecture::ALL`, `NativeArtifactRole::ALL`, `ArtifactUpdateChannel::ALL`, `CompatibilitySuiteIdFormDescriptor::ALL`, `HandshakeKeyCommitmentFormDescriptor::ALL`, `PqKeyCommitmentFormDescriptor::ALL`, `SingleUsePayloadKind::ALL`, `VerifiedArtifactAttestationFormDescriptor::ALL`, `VerifiedAttestationSlotInheritance::canonical()`, `ArtifactVerifierCrossSlotRelation::ALL`, `ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`) via `ArtifactVerifierDeclaration::from_profile` and seals it with `settings` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `ArtifactVerifierDeclaration::from_profile` from [`artifact_verifier_port::declaration`].
//!   Outcome: returns `SigstoreVerifierDeclaration` whose accessors expose the exact static `ArtifactVerifierDeclaration`, `SigstoreVerifierSettings`, `ArtifactVerifierIdentifier::Sigstore`, `ZeroInnerFamilies`, and `NonIrreversiblePreExecutionCheck`.
//!
//! Branches (`SigstoreVerifierDeclaration::admits_target_os`):
//! - `BRANCH-ADMITS-TARGET-OS-ALLOWED`: Condition: `target_os` belongs to `self.declaration.accepted_target_oses()` and `self.settings.allowed_target_oses()`. Decision: confirms host OS is admitted by both the canonical Sigstore matrix and validated operator settings (`IC-02`, `S30@v2`). Dependency: `ArtifactVerifierDeclaration::accepted_target_oses` from [`artifact_verifier_port::declaration`] and `SigstoreVerifierSettings::allowed_target_oses` from [`crate::settings`]. Outcome: returns `true`.
//! - `BRANCH-ADMITS-TARGET-OS-DISALLOWED`: Condition: `target_os` is absent from `self.settings.allowed_target_oses()`. Decision: refuses host OS excluded by validated operator settings (`IC-02`, `S30@v2`). Dependency: `ArtifactVerifierDeclaration::accepted_target_oses` from [`artifact_verifier_port::declaration`] and `SigstoreVerifierSettings::allowed_target_oses` from [`crate::settings`]. Outcome: returns `false`.
//!
//! Branches (`SigstoreVerifierDeclaration::admits_signer_lifecycle`):
//! - `BRANCH-ADMITS-LIFECYCLE-ACTIVE`: Condition: `lifecycle_state` is `SigningKeyLifecycleState::Active` under `HistoricalSignerPolicy::ValidityWindow` or `HistoricalSignerPolicy::ActiveOnly`. Decision: exhaustive `match` over `(self.settings.historical_signer_policy(), lifecycle_state)` admits active signing keys (`XA-08@v2`). Dependency: `SigstoreVerifierSettings::historical_signer_policy` from [`crate::settings`]. Outcome: returns `true`.
//! - `BRANCH-ADMITS-LIFECYCLE-HISTORICAL-VALIDITY-WINDOW`: Condition: `self.settings.historical_signer_policy()` is `HistoricalSignerPolicy::ValidityWindow` and `lifecycle_state` is `SigningKeyLifecycleState::RetiredHistorical`. Decision: exhaustive `match` admits rotated historical signing keys within their validity window (`XA-08@v2`). Dependency: `SigstoreVerifierSettings::historical_signer_policy` from [`crate::settings`]. Outcome: returns `true`.
//! - `BRANCH-REFUSES-LIFECYCLE-HISTORICAL-ACTIVE-ONLY`: Condition: `self.settings.historical_signer_policy()` is `HistoricalSignerPolicy::ActiveOnly` and `lifecycle_state` is `SigningKeyLifecycleState::RetiredHistorical`. Decision: exhaustive `match` refuses retired historical signing keys under active-only policy (`XA-08@v2`). Dependency: `SigstoreVerifierSettings::historical_signer_policy` from [`crate::settings`]. Outcome: returns `false`.
//! - `BRANCH-REFUSES-LIFECYCLE-REVOKED`: Condition: `lifecycle_state` is `SigningKeyLifecycleState::Revoked` under `HistoricalSignerPolicy::ValidityWindow` or `HistoricalSignerPolicy::ActiveOnly`. Decision: exhaustive `match` refuses revoked signing keys unconditionally regardless of operator settings (`XA-08@v2`). Dependency: `SigstoreVerifierSettings::historical_signer_policy` from [`crate::settings`]. Outcome: returns `false`.
//!
//! Branches (`SigstoreVerifierDeclaration::admits_plan_bounds`):
//! - `BRANCH-ADMITS-PLAN-BOUNDS-SATISFIED`: Condition: `self.admits_target_os(plan_params.target_os())` is `true`, `plan_params.trusted_signers().len() <= self.settings.max_trusted_signer_keys()`, `plan_params.max_artifact_bytes() <= self.settings.max_artifact_bytes()`, `plan_params.max_signature_bundle_bytes() <= self.settings.max_signature_bundle_bytes()`, and `plan_params.max_provenance_payload_bytes() <= self.settings.max_provenance_payload_bytes()`.
//!   Decision: confirms stage plan parameters satisfy every validated Sigstore target-OS, signer-key-count, and pre-parse byte-ceiling bound (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `Self::admits_target_os`, `ArtifactVerifierPlanParams` accessors from [`artifact_verifier_port::declaration`], and `SigstoreVerifierSettings` accessors from [`crate::settings`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-PLAN-BOUNDS-EXCEEDED-OR-OS-DISALLOWED`: Condition: `self.admits_target_os(plan_params.target_os())` is `false`, or `plan_params.trusted_signers().len() > self.settings.max_trusted_signer_keys()`, or `plan_params.max_artifact_bytes() > self.settings.max_artifact_bytes()`, or `plan_params.max_signature_bundle_bytes() > self.settings.max_signature_bundle_bytes()`, or `plan_params.max_provenance_payload_bytes() > self.settings.max_provenance_payload_bytes()`.
//!   Decision: refuses stage plan parameters exceeding validated Sigstore operational bounds or targeting a disallowed host OS (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!   Dependency: `Self::admits_target_os`, `ArtifactVerifierPlanParams` accessors from [`artifact_verifier_port::declaration`], and `SigstoreVerifierSettings` accessors from [`crate::settings`].
//!   Outcome: returns `false`.
//!
//! Branches (`sigstore_verifier_declaration`):
//! - `BRANCH-DECLARE-SIGSTORE-VERIFIER`: Condition: caller supplies `&SigstoreVerifierDeclarationDeps`, `SigstoreVerifierDeclarationParams`, and `SigstoreVerifierDeclarationPayload { settings }`. Decision: delegates infallibly to `SigstoreVerifierDeclaration::from_validated(ValidatedSigstoreDeclarationParams { settings: payload.settings })` with zero process-boundary or inner-family calls (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`). Dependency: `SigstoreVerifierDeclaration::from_validated`. Outcome: returns `SigstoreVerifierDeclaration` (`SigstoreVerifierDeclarationReturn`).

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierPlanParams,
    ArtifactVerifierSideEffectDeclaration, CanonicalMemberDeclarationParams,
    SigningKeyLifecycleState,
};

use crate::settings::{HistoricalSignerPolicy, SigstoreVerifierSettings};

impl SigstoreVerifierDeclaration {
    /// Constructs the canonical Sigstore [`ArtifactVerifierDeclaration`] infallibly via [`ArtifactVerifierDeclaration::from_profile`] and seals it with already-validated [`SigstoreVerifierSettings`] (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    #[must_use]
    pub fn from_validated(params: ValidatedSigstoreDeclarationParams) -> Self {
        let declaration =
            ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams {
                identifier: SIGSTORE_VERIFIER_IDENTIFIER,
            });
        Self {
            declaration,
            settings: params.settings,
        }
    }

    /// Returns a read-only reference to the canonical [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub const fn artifact_verifier_declaration(&self) -> &ArtifactVerifierDeclaration {
        &self.declaration
    }

    /// Consumes this wrapper and returns the owned canonical [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub fn into_artifact_verifier_declaration(self) -> ArtifactVerifierDeclaration {
        self.declaration
    }

    /// Returns a read-only reference to the validated [`SigstoreVerifierSettings`].
    #[must_use]
    pub const fn settings(&self) -> &SigstoreVerifierSettings {
        &self.settings
    }

    /// Returns the closed verifier member identifier ([`SIGSTORE_VERIFIER_IDENTIFIER`]).
    #[must_use]
    pub const fn identifier(&self) -> ArtifactVerifierIdentifier {
        self.declaration.identifier()
    }

    /// Returns the leaf inner-family selection policy ([`SIGSTORE_INNER_SELECTION_POLICY`]).
    #[must_use]
    pub const fn inner_selection_policy(&self) -> ArtifactVerifierInnerSelectionPolicy {
        self.declaration.inner_selection_policy()
    }

    /// Returns the pre-execution side-effect declaration ([`SIGSTORE_SIDE_EFFECT_DECLARATION`]).
    #[must_use]
    pub const fn side_effect_declaration(&self) -> ArtifactVerifierSideEffectDeclaration {
        self.declaration.side_effect_declaration()
    }

    /// Returns `true` if `target_os` is admitted by both the canonical Sigstore matrix and validated operator settings (`IC-02`, `S30@v2`).
    #[must_use]
    pub fn admits_target_os(&self, target_os: ArtifactTargetOs) -> bool {
        self.declaration.accepted_target_oses().contains(&target_os)
            && self.settings.allowed_target_oses().contains(&target_os)
    }

    /// Evaluates signing-key lifecycle admission against `settings.historical_signer_policy()`, refusing [`SigningKeyLifecycleState::Revoked`] unconditionally (`XA-08@v2`).
    #[must_use]
    pub const fn admits_signer_lifecycle(&self, lifecycle_state: SigningKeyLifecycleState) -> bool {
        match (self.settings.historical_signer_policy(), lifecycle_state) {
            (
                HistoricalSignerPolicy::ValidityWindow | HistoricalSignerPolicy::ActiveOnly,
                SigningKeyLifecycleState::Active,
            )
            | (
                HistoricalSignerPolicy::ValidityWindow,
                SigningKeyLifecycleState::RetiredHistorical,
            ) => true,
            (HistoricalSignerPolicy::ActiveOnly, SigningKeyLifecycleState::RetiredHistorical)
            | (
                HistoricalSignerPolicy::ValidityWindow | HistoricalSignerPolicy::ActiveOnly,
                SigningKeyLifecycleState::Revoked,
            ) => false,
        }
    }

    /// Returns `true` if `plan_params` targets an allowed host OS and satisfies every validated Sigstore signer-key and pre-parse byte ceiling (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
    #[must_use]
    pub fn admits_plan_bounds(&self, plan_params: &ArtifactVerifierPlanParams) -> bool {
        self.admits_target_os(plan_params.target_os())
            && plan_params.trusted_signers().len() <= self.settings.max_trusted_signer_keys()
            && plan_params.max_artifact_bytes() <= self.settings.max_artifact_bytes()
            && plan_params.max_signature_bundle_bytes()
                <= self.settings.max_signature_bundle_bytes()
            && plan_params.max_provenance_payload_bytes()
                <= self.settings.max_provenance_payload_bytes()
    }
}

/// Primary four-slot standalone declaration constructor delegating infallibly to [`SigstoreVerifierDeclaration::from_validated`] with zero process-boundary or inner-family calls (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-DECLARE-SIGSTORE-VERIFIER
/// // Contract: sigstore_verifier_declaration returns the sealed SigstoreVerifierDeclaration matching from_validated(payload.settings) with zero inner-family calls.
/// // Arrange: fieldless deps and params paired with shipped default SigstoreVerifierSettings in payload.
/// // Act: call sigstore_verifier_declaration(&deps, params, payload).
/// // Assert: returned declaration carries SIGSTORE_VERIFIER_IDENTIFIER, SIGSTORE_INNER_SELECTION_POLICY, and SIGSTORE_SIDE_EFFECT_DECLARATION.
/// use adapter_artifact_verifier_sigstore::declaration::{
///     SIGSTORE_INNER_SELECTION_POLICY, SIGSTORE_SIDE_EFFECT_DECLARATION,
///     SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclarationDeps,
///     SigstoreVerifierDeclarationParams, SigstoreVerifierDeclarationPayload,
///     sigstore_verifier_declaration,
/// };
/// use adapter_artifact_verifier_sigstore::settings::SigstoreVerifierSettings;
///
/// // Arrange
/// let deps = SigstoreVerifierDeclarationDeps {};
/// let params = SigstoreVerifierDeclarationParams {};
/// let payload = SigstoreVerifierDeclarationPayload {
///     settings: SigstoreVerifierSettings::shipped_defaults(),
/// };
///
/// // Act
/// let declaration = sigstore_verifier_declaration(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.identifier(), SIGSTORE_VERIFIER_IDENTIFIER);
/// assert_eq!(
///     declaration.inner_selection_policy(),
///     SIGSTORE_INNER_SELECTION_POLICY
/// );
/// assert_eq!(
///     declaration.side_effect_declaration(),
///     SIGSTORE_SIDE_EFFECT_DECLARATION
/// );
/// ```
#[must_use]
pub fn sigstore_verifier_declaration(
    _deps: &SigstoreVerifierDeclarationDeps,
    _params: SigstoreVerifierDeclarationParams,
    payload: SigstoreVerifierDeclarationPayload,
) -> SigstoreVerifierDeclarationReturn {
    SigstoreVerifierDeclaration::from_validated(ValidatedSigstoreDeclarationParams {
        settings: payload.settings,
    })
}
