//! Closed bounded form-descriptor implementations (`SignedArtifactBundleFormDescriptor`, `ArtifactProvenanceFormDescriptor`, and `VerifiedArtifactAttestationFormDescriptor`) for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactProvenanceFormDescriptorAdmissionReturn,
    ArtifactTargetOs, ArtifactVerifierDomain, ArtifactVerifierIdentifier, NativeArtifactRole,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleFormDescriptorAdmissionReturn,
    VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationFormDescriptorAdmissionReturn,
};
use super::interface_error::ArtifactVerifierDeclarationError;

impl SignedArtifactBundleFormDescriptor {
    /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::SigstoreCosignBundle,
        Self::AuthenticodeSignedBinary,
        Self::AppleNotarizedTicket,
    ];

    /// Total canonical lowercase snake-case spelling for this closed form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SigstoreCosignBundle => "signed_bundle_sigstore_cosign",
            Self::AuthenticodeSignedBinary => "signed_bundle_authenticode_binary",
            Self::AppleNotarizedTicket => "signed_bundle_apple_notarized_ticket",
        }
    }

    /// Admits boundary text into its owning [`SignedArtifactBundleFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> SignedArtifactBundleFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ArtifactVerifierDomain::SignedBundleForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`, `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SigstoreCosignBundle => 1_u8,
            Self::AuthenticodeSignedBinary => 2_u8,
            Self::AppleNotarizedTicket => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignedArtifactBundleFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignedArtifactBundleFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ArtifactVerifierDomain::SignedBundleForm,
            wire_code,
        )
    }

    /// Returns the owning [`ArtifactVerifierIdentifier`] for this bundle form.
    #[must_use]
    pub const fn required_verifier(self) -> ArtifactVerifierIdentifier {
        match self {
            Self::SigstoreCosignBundle => ArtifactVerifierIdentifier::Sigstore,
            Self::AuthenticodeSignedBinary => ArtifactVerifierIdentifier::Authenticode,
            Self::AppleNotarizedTicket => ArtifactVerifierIdentifier::AppleNotarization,
        }
    }

    /// Returns `true` when this bundle form's verifier supports `target_os`.
    #[must_use]
    pub const fn admits_target_os(self, target_os: ArtifactTargetOs) -> bool {
        self.required_verifier().admits_target_os(target_os)
    }
}

impl TryFrom<&str> for SignedArtifactBundleFormDescriptor {
    type Error = ArtifactVerifierDeclarationError;

    fn try_from(value: &str) -> SignedArtifactBundleFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SignedArtifactBundleFormDescriptor {
    type Error = ArtifactVerifierDeclarationError;

    fn try_from(value: u8) -> SignedArtifactBundleFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ArtifactProvenanceFormDescriptor {
    /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::TransparencyLogAttestation,
        Self::TimestampedCounterSignature,
        Self::StapledNotarizationReceipt,
    ];

    /// Total canonical lowercase snake-case spelling for this closed form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TransparencyLogAttestation => "provenance_transparency_log_attestation",
            Self::TimestampedCounterSignature => "provenance_timestamped_countersignature",
            Self::StapledNotarizationReceipt => "provenance_stapled_notarization_receipt",
        }
    }

    /// Admits boundary text into its owning [`ArtifactProvenanceFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> ArtifactProvenanceFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ArtifactVerifierDomain::ProvenanceForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`, `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TransparencyLogAttestation => 1_u8,
            Self::TimestampedCounterSignature => 2_u8,
            Self::StapledNotarizationReceipt => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`ArtifactProvenanceFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ArtifactProvenanceFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ArtifactVerifierDomain::ProvenanceForm,
            wire_code,
        )
    }

    /// Returns the paired [`SignedArtifactBundleFormDescriptor`] for this provenance form.
    #[must_use]
    pub const fn compatible_bundle_form(self) -> SignedArtifactBundleFormDescriptor {
        match self {
            Self::TransparencyLogAttestation => {
                SignedArtifactBundleFormDescriptor::SigstoreCosignBundle
            }
            Self::TimestampedCounterSignature => {
                SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary
            }
            Self::StapledNotarizationReceipt => {
                SignedArtifactBundleFormDescriptor::AppleNotarizedTicket
            }
        }
    }
}

impl TryFrom<&str> for ArtifactProvenanceFormDescriptor {
    type Error = ArtifactVerifierDeclarationError;

    fn try_from(value: &str) -> ArtifactProvenanceFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ArtifactProvenanceFormDescriptor {
    type Error = ArtifactVerifierDeclarationError;

    fn try_from(value: u8) -> ArtifactProvenanceFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl VerifiedArtifactAttestationFormDescriptor {
    /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::FreshInstallActivation, Self::AtomicUpgradeCutover];

    /// Total canonical lowercase snake-case spelling for this closed form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FreshInstallActivation => "verified_artifact_fresh_install_activation",
            Self::AtomicUpgradeCutover => "verified_artifact_atomic_upgrade_cutover",
        }
    }

    /// Admits boundary text into its owning [`VerifiedArtifactAttestationFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> VerifiedArtifactAttestationFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ArtifactVerifierDomain::VerifiedAttestationForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`, `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FreshInstallActivation => 1_u8,
            Self::AtomicUpgradeCutover => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`VerifiedArtifactAttestationFormDescriptor`] variant.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> VerifiedArtifactAttestationFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ArtifactVerifierDomain::VerifiedAttestationForm,
            wire_code,
        )
    }

    /// Deterministically computes the output attestation form for `role` ahead of execution.
    #[must_use]
    pub const fn for_artifact_role(role: NativeArtifactRole) -> Self {
        match role {
            NativeArtifactRole::StandaloneExecutable | NativeArtifactRole::SystemInstaller => {
                Self::FreshInstallActivation
            }
            NativeArtifactRole::AtomicUpdatePackage => Self::AtomicUpgradeCutover,
        }
    }

    /// Returns `true` when `role` is admitted by `self`.
    #[must_use]
    pub const fn admits_artifact_role(self, role: NativeArtifactRole) -> bool {
        match (self, role) {
            (
                Self::FreshInstallActivation,
                NativeArtifactRole::StandaloneExecutable | NativeArtifactRole::SystemInstaller,
            )
            | (Self::AtomicUpgradeCutover, NativeArtifactRole::AtomicUpdatePackage) => true,
            (Self::FreshInstallActivation, NativeArtifactRole::AtomicUpdatePackage)
            | (
                Self::AtomicUpgradeCutover,
                NativeArtifactRole::StandaloneExecutable | NativeArtifactRole::SystemInstaller,
            ) => false,
        }
    }
}

impl TryFrom<&str> for VerifiedArtifactAttestationFormDescriptor {
    type Error = ArtifactVerifierDeclarationError;

    fn try_from(value: &str) -> VerifiedArtifactAttestationFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for VerifiedArtifactAttestationFormDescriptor {
    type Error = ArtifactVerifierDeclarationError;

    fn try_from(value: u8) -> VerifiedArtifactAttestationFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
