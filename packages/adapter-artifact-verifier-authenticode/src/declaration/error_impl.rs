//! `std::fmt::Display` and `std::error::Error` implementations for [`AuthenticodeDeclarationPolicyViolation`].

use std::fmt;

use super::interface::AuthenticodeDeclarationPolicyViolation;

impl fmt::Display for AuthenticodeDeclarationPolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TargetOsNotWindows { target_os } => write!(
                f,
                "authenticode declaration requires windows target OS, got {}",
                target_os.name()
            ),
            Self::TargetArchitectureNotAllowed { target_arch } => write!(
                f,
                "authenticode declaration settings disallow target architecture {}",
                target_arch.name()
            ),
            Self::ArtifactRoleNotAllowed { artifact_role } => write!(
                f,
                "authenticode declaration settings disallow artifact role {}",
                artifact_role.name()
            ),
            Self::UpdateChannelNotAllowed { update_channel } => write!(
                f,
                "authenticode declaration settings disallow update channel {}",
                update_channel.name()
            ),
            Self::ArtifactByteCeilingExceedsSettings {
                plan_max_bytes,
                settings_max_bytes,
            } => write!(
                f,
                "plan max_artifact_bytes ({plan_max_bytes}) exceeds settings max_artifact_bytes ({settings_max_bytes})"
            ),
            Self::SignatureBundleByteCeilingExceedsSettings {
                plan_max_bytes,
                settings_max_bytes,
            } => write!(
                f,
                "plan max_signature_bundle_bytes ({plan_max_bytes}) exceeds settings max_signature_bundle_bytes ({settings_max_bytes})"
            ),
            Self::ProvenancePayloadByteCeilingExceedsSettings {
                plan_max_bytes,
                settings_max_bytes,
            } => write!(
                f,
                "plan max_provenance_payload_bytes ({plan_max_bytes}) exceeds settings max_provenance_payload_bytes ({settings_max_bytes})"
            ),
            Self::TrustedSignerCountExceedsSettings {
                plan_signer_count,
                settings_max_signers,
            } => write!(
                f,
                "plan trusted_signers count ({plan_signer_count}) exceeds settings max_trusted_signer_keys ({settings_max_signers})"
            ),
        }
    }
}

impl std::error::Error for AuthenticodeDeclarationPolicyViolation {}
