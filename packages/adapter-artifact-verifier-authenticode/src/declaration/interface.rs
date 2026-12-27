//! Public static constants, settings-bound declaration product, four-slot trusted declaration signatures, and secret-free plan-policy violation error types for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierDeclaration, ArtifactVerifierInnerSelectionPolicy,
    ArtifactVerifierSideEffectDeclaration, NativeArtifactRole,
    VerifiedArtifactAttestationFormDescriptor, VerifiedAttestationSlotInheritance,
};

use crate::settings::AuthenticodeVerifierSettings;

/// Fixed inner-family selection policy declaring zero inner family calls for pre-execution Authenticode verification (`S30@v2`).
pub const AUTHENTICODE_INNER_SELECTION_POLICY: ArtifactVerifierInnerSelectionPolicy =
    ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies;

/// Fixed side-effect declaration binding stateless idempotent pre-execution verification (`SI-04@v2`).
pub const AUTHENTICODE_SIDE_EFFECT_DECLARATION: ArtifactVerifierSideEffectDeclaration =
    ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck;

/// Fixed canonical output-slot inheritance for pre-run DAG fold provenance tracking.
pub const AUTHENTICODE_OUTPUT_INHERITANCE: VerifiedAttestationSlotInheritance =
    VerifiedAttestationSlotInheritance::canonical();

/// Secret-free uniquely owned plan-policy violation returned when [`artifact_verifier_port::declaration::ArtifactVerifierPlanParams`] exceeds or contradicts settings-bound Authenticode declaration policy (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeDeclarationPolicyViolation {
    /// Plan target OS is non-Windows (`Linux` or `Macos`), refused because Authenticode verifies Windows PE and installer binaries alone (`IC-02`, `S30@v2`).
    TargetOsNotWindows {
        /// Non-Windows host target OS presented by plan parameters.
        target_os: ArtifactTargetOs,
    },
    /// Plan target CPU architecture is absent from `AuthenticodeVerifierSettings::allowed_target_architectures` (`IC-02`).
    TargetArchitectureNotAllowed {
        /// Disallowed host target CPU architecture presented by plan parameters.
        target_arch: ArtifactTargetArchitecture,
    },
    /// Plan expected native artifact role is absent from `AuthenticodeVerifierSettings::allowed_artifact_roles` (`SI-04@v2`, `IC-02`).
    ArtifactRoleNotAllowed {
        /// Disallowed native artifact role presented by plan parameters.
        artifact_role: NativeArtifactRole,
    },
    /// Plan required update channel is absent from `AuthenticodeVerifierSettings::allowed_update_channels` (`XA-08@v2`).
    UpdateChannelNotAllowed {
        /// Disallowed update channel presented by plan parameters.
        update_channel: ArtifactUpdateChannel,
    },
    /// Plan artifact byte ceiling exceeds `AuthenticodeVerifierSettings::max_artifact_bytes` (`SI-04@v2`).
    ArtifactByteCeilingExceedsSettings {
        /// Plan parameter artifact byte ceiling.
        plan_max_bytes: u64,
        /// Admitted settings artifact byte ceiling.
        settings_max_bytes: u64,
    },
    /// Plan signature-bundle byte ceiling exceeds `AuthenticodeVerifierSettings::max_signature_bundle_bytes` (`SI-04@v2`).
    SignatureBundleByteCeilingExceedsSettings {
        /// Plan parameter signature-bundle byte ceiling.
        plan_max_bytes: usize,
        /// Admitted settings signature-bundle byte ceiling.
        settings_max_bytes: usize,
    },
    /// Plan provenance-payload byte ceiling exceeds `AuthenticodeVerifierSettings::max_provenance_payload_bytes` (`SI-04@v2`, `XA-08@v2`).
    ProvenancePayloadByteCeilingExceedsSettings {
        /// Plan parameter provenance-payload byte ceiling.
        plan_max_bytes: usize,
        /// Admitted settings provenance-payload byte ceiling.
        settings_max_bytes: usize,
    },
    /// Plan trusted-signer count exceeds `AuthenticodeVerifierSettings::max_trusted_signer_keys` (`XA-08@v2`).
    TrustedSignerCountExceedsSettings {
        /// Number of trusted signers in plan parameters.
        plan_signer_count: usize,
        /// Admitted settings maximum trusted signer keys.
        settings_max_signers: usize,
    },
}

/// Explicit two-arm return alias for [`AuthenticodeVerifierDeclaration::check_plan_params`].
pub type AuthenticodePlanParamsCheckReturn = Result<(), AuthenticodeDeclarationPolicyViolation>;

/// Infallibly constructed settings-bound declaration product for `adapter-artifact-verifier-authenticode` (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticodeVerifierDeclaration {
    pub(super) port_declaration: ArtifactVerifierDeclaration,
    pub(super) settings: AuthenticodeVerifierSettings,
    pub(super) emitted_attestation_forms: BTreeSet<VerifiedArtifactAttestationFormDescriptor>,
}

/// Collaborator slot for [`super::declare_authenticode_verifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareAuthenticodeVerifierDeps {}

/// Parameter slot for [`super::declare_authenticode_verifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareAuthenticodeVerifierParams {}

/// Validated settings payload slot for [`super::declare_authenticode_verifier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareAuthenticodeVerifierPayload {
    /// Already-validated Authenticode verifier settings from [`crate::settings`].
    pub settings: AuthenticodeVerifierSettings,
}

/// Explicit return alias for [`super::declare_authenticode_verifier`].
pub type DeclareAuthenticodeVerifierReturn = AuthenticodeVerifierDeclaration;

/// Function-pointer alias matching [`super::declare_authenticode_verifier`].
pub type DeclareAuthenticodeVerifierFn = fn(
    &DeclareAuthenticodeVerifierDeps,
    DeclareAuthenticodeVerifierParams,
    DeclareAuthenticodeVerifierPayload,
) -> DeclareAuthenticodeVerifierReturn;
