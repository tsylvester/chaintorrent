//! Outer `PartialEq`/`Eq`, secret-free `Debug` and `Display` formatting, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::SIGSTORE_VERIFIER_IDENTIFIER;

use super::interface::{
    CosignBundleDefect, RekorAttestationDefect, SigstoreVerifierError, SigstoreVerifierErrorKind,
};

fn tickets_equal(left: &Option<SingleUseWrapper>, right: &Option<SingleUseWrapper>) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.as_ref().map(SingleUseWrapper::form_descriptor)
            == right.as_ref().map(SingleUseWrapper::form_descriptor)
    }
}

impl Display for CosignBundleDefect {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Display for RekorAttestationDefect {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Display for SigstoreVerifierErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ArtifactSizeCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "artifact_size_ceiling_exceeded(actual_bytes={actual_bytes}, max_bytes={max_bytes})"
            ),
            Self::BundleSizeCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "bundle_size_ceiling_exceeded(actual_bytes={actual_bytes}, max_bytes={max_bytes})"
            ),
            Self::ProvenanceSizeCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "provenance_size_ceiling_exceeded(actual_bytes={actual_bytes}, max_bytes={max_bytes})"
            ),
            Self::ArtifactDigestMismatch => f.write_str("artifact_digest_mismatch"),
            Self::BundleDigestMismatch => f.write_str("bundle_digest_mismatch"),
            Self::CompatibilitySuiteDigestMismatch => {
                f.write_str("compatibility_suite_digest_mismatch")
            }
            Self::MalformedCosignBundle { detail } => {
                write!(f, "malformed_cosign_bundle(detail={detail})")
            }
            Self::MalformedRekorAttestation { detail } => {
                write!(f, "malformed_rekor_attestation(detail={detail})")
            }
            Self::CosignSignatureVerificationFailed => {
                f.write_str("cosign_signature_verification_failed")
            }
            Self::UnsupportedTargetOs { target_os } => {
                write!(f, "unsupported_target_os(target_os={})", target_os.name())
            }
            Self::TargetArchitectureMismatch {
                expected_arch,
                actual_arch,
            } => write!(
                f,
                "target_architecture_mismatch(expected_arch={}, actual_arch={})",
                expected_arch.name(),
                actual_arch.name()
            ),
            Self::ArtifactRoleMismatch {
                expected_role,
                actual_role,
            } => write!(
                f,
                "artifact_role_mismatch(expected_role={}, actual_role={})",
                expected_role.name(),
                actual_role.name()
            ),
            Self::UpdateChannelMismatch {
                expected_channel,
                actual_channel,
            } => write!(
                f,
                "update_channel_mismatch(expected_channel={}, actual_channel={})",
                expected_channel.name(),
                actual_channel.name()
            ),
            Self::ReleaseVersionDowngradeRefused {
                installed_floor,
                candidate_version,
            } => write!(
                f,
                "release_version_downgrade_refused(installed_floor={}.{}.{}+{}, candidate_version={}.{}.{}+{})",
                installed_floor.major(),
                installed_floor.minor(),
                installed_floor.patch(),
                installed_floor.build_sequence(),
                candidate_version.major(),
                candidate_version.minor(),
                candidate_version.patch(),
                candidate_version.build_sequence()
            ),
            Self::UntrustedSignerCommitment => f.write_str("untrusted_signer_commitment"),
            Self::SignerLifecycleRefused {
                lifecycle_state,
                timestamp_decision,
            } => write!(
                f,
                "signer_lifecycle_refused(lifecycle_state={}, timestamp_decision={})",
                lifecycle_state.name(),
                timestamp_decision.name()
            ),
            Self::RotationAnchorPolicyRefused => f.write_str("rotation_anchor_policy_refused"),
            Self::SingleUseTicketPolicyRefused { received_form } => match received_form {
                Some(form) => write!(f, "single_use_ticket_policy_refused(received_form={form})"),
                None => f.write_str("single_use_ticket_policy_refused(received_form=none)"),
            },
            Self::PortDeclarationRefusal(inner) => {
                write!(f, "port_declaration_refusal({inner})")
            }
            Self::PlanBoundsExceeded => f.write_str("plan_bounds_exceeded"),
            Self::VerificationDeadlineExceeded { deadline_millis } => {
                write!(
                    f,
                    "verification_deadline_exceeded(deadline_millis={deadline_millis})"
                )
            }
            Self::SingleUseWrapperFailure(inner) => {
                write!(f, "single_use_wrapper_failure({inner})")
            }
            Self::IdempotencyPrimitiveFailure(inner) => {
                write!(f, "idempotency_primitive_failure({inner})")
            }
            Self::SecretWrapperFailure(inner) => {
                write!(f, "secret_wrapper_failure({inner})")
            }
        }
    }
}

impl PartialEq for SigstoreVerifierError {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && tickets_equal(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for SigstoreVerifierError {}

impl Debug for SigstoreVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket_form()
            .map(|form| form.to_string());
        f.debug_struct("SigstoreVerifierError")
            .field("package", &"adapter-artifact-verifier-sigstore")
            .field("verifier", &SIGSTORE_VERIFIER_IDENTIFIER.name())
            .field("disposition", &self.disposition().name())
            .field("kind", &self.kind)
            .field("unconsumed_single_use_ticket_form", &ticket_form)
            .field("recovery_action", &self.recovery_action().name())
            .finish()
    }
}

impl Display for SigstoreVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "adapter-artifact-verifier-sigstore {} on {}",
            self.disposition().name(),
            SIGSTORE_VERIFIER_IDENTIFIER.name()
        )?;
        match self.unconsumed_single_use_ticket_form() {
            Some(ticket_form) => write!(f, " (ticket_form={ticket_form}): ")?,
            None => write!(f, " (ticket_form=none): ")?,
        }
        write!(
            f,
            "{} [recovery={}]",
            self.kind,
            self.recovery_action().name()
        )
    }
}

impl Error for SigstoreVerifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            SigstoreVerifierErrorKind::PortDeclarationRefusal(inner) => Some(inner),
            SigstoreVerifierErrorKind::SingleUseWrapperFailure(inner) => Some(inner),
            SigstoreVerifierErrorKind::IdempotencyPrimitiveFailure(inner) => Some(inner),
            SigstoreVerifierErrorKind::SecretWrapperFailure(inner) => Some(inner),
            SigstoreVerifierErrorKind::ArtifactSizeCeilingExceeded { .. }
            | SigstoreVerifierErrorKind::BundleSizeCeilingExceeded { .. }
            | SigstoreVerifierErrorKind::ProvenanceSizeCeilingExceeded { .. }
            | SigstoreVerifierErrorKind::ArtifactDigestMismatch
            | SigstoreVerifierErrorKind::BundleDigestMismatch
            | SigstoreVerifierErrorKind::CompatibilitySuiteDigestMismatch
            | SigstoreVerifierErrorKind::MalformedCosignBundle { .. }
            | SigstoreVerifierErrorKind::MalformedRekorAttestation { .. }
            | SigstoreVerifierErrorKind::CosignSignatureVerificationFailed
            | SigstoreVerifierErrorKind::UnsupportedTargetOs { .. }
            | SigstoreVerifierErrorKind::TargetArchitectureMismatch { .. }
            | SigstoreVerifierErrorKind::ArtifactRoleMismatch { .. }
            | SigstoreVerifierErrorKind::UpdateChannelMismatch { .. }
            | SigstoreVerifierErrorKind::ReleaseVersionDowngradeRefused { .. }
            | SigstoreVerifierErrorKind::UntrustedSignerCommitment
            | SigstoreVerifierErrorKind::SignerLifecycleRefused { .. }
            | SigstoreVerifierErrorKind::RotationAnchorPolicyRefused
            | SigstoreVerifierErrorKind::SingleUseTicketPolicyRefused { .. }
            | SigstoreVerifierErrorKind::PlanBoundsExceeded
            | SigstoreVerifierErrorKind::VerificationDeadlineExceeded { .. } => None,
        }
    }
}
