//! Outer `PartialEq`/`Eq`, secret-free `Debug` and `Display` formatting, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    AuthenticodeVerifierError, AuthenticodeVerifierErrorTicketSplit, AuthenticodeVerifierFailure,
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

impl Display for AuthenticodeVerifierFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeclarationPolicyViolation(violation) => {
                write!(f, "declaration_policy_violation: {violation}")
            }
            Self::DeclarationReceiptInvalid(inner) => {
                write!(f, "declaration_receipt_invalid: {inner}")
            }
            Self::SingleUseTicketRefused(inner) => {
                write!(f, "single_use_ticket_refused: {inner}")
            }
            Self::TargetPlatformMismatch {
                expected_os,
                actual_os,
                expected_arch,
                actual_arch,
            } => write!(
                f,
                "target_platform_mismatch(expected={}/{}, actual={}/{})",
                expected_os.name(),
                expected_arch.name(),
                actual_os.name(),
                actual_arch.name()
            ),
            Self::ArtifactRoleOrChannelMismatch {
                expected_role,
                actual_role,
                expected_channel,
                actual_channel,
            } => write!(
                f,
                "artifact_role_or_channel_mismatch(expected={}/{}, actual={}/{})",
                expected_role.name(),
                expected_channel.name(),
                actual_role.name(),
                actual_channel.name()
            ),
            Self::DowngradeRefused {
                candidate_version,
                floor_version,
                policy,
            } => write!(
                f,
                "downgrade_refused(candidate={}.{}.{}+{}, floor={}.{}.{}+{}, policy={})",
                candidate_version.major(),
                candidate_version.minor(),
                candidate_version.patch(),
                candidate_version.build_sequence(),
                floor_version.major(),
                floor_version.minor(),
                floor_version.patch(),
                floor_version.build_sequence(),
                policy.name()
            ),
            Self::ArtifactPayloadCeilingExceeded {
                declared_bytes,
                max_allowed_bytes,
            } => write!(
                f,
                "artifact_payload_ceiling_exceeded(declared_bytes={declared_bytes}, max_allowed_bytes={max_allowed_bytes})"
            ),
            Self::SignatureOrProvenanceCeilingExceeded {
                slot,
                actual_bytes,
                max_allowed_bytes,
            } => write!(
                f,
                "signature_or_provenance_ceiling_exceeded(slot={}, actual_bytes={actual_bytes}, max_allowed_bytes={max_allowed_bytes})",
                slot.name()
            ),
            Self::ArtifactDigestMismatch => {
                write!(f, "artifact_digest_mismatch(algorithm=sha-512)")
            }
            Self::CrossSlotBindingMismatch { relation } => {
                write!(
                    f,
                    "cross_slot_binding_mismatch(relation={})",
                    relation.name()
                )
            }
            Self::UntrustedOrRevokedSigner {
                lifecycle_state,
                timestamp_decision,
            } => {
                let lifecycle = match lifecycle_state {
                    Some(state) => state.name(),
                    None => "untrusted",
                };
                let decision = match timestamp_decision {
                    Some(ts) => ts.name(),
                    None => "none",
                };
                write!(
                    f,
                    "untrusted_or_revoked_signer(lifecycle={lifecycle}, timestamp_decision={decision})"
                )
            }
            Self::Pkcs7StructureInvalid { detail } => {
                write!(f, "pkcs7_structure_invalid(detail={})", detail.name())
            }
            Self::CountersignatureTimestampInvalid { detail } => {
                write!(
                    f,
                    "countersignature_timestamp_invalid(detail={})",
                    detail.name()
                )
            }
            Self::WinVerifyTrustRefused {
                trust_status_code,
                detail,
            } => write!(
                f,
                "win_verify_trust_refused(trust_status_code=0x{trust_status_code:08x}, detail={})",
                detail.name()
            ),
            Self::HostPlatformNotWindows => {
                write!(f, "host_platform_not_windows(required=windows)")
            }
            Self::TrustProviderUnavailable { os_error_code } => write!(
                f,
                "trust_provider_unavailable(os_error_code={os_error_code})"
            ),
            Self::VerificationDeadlineExceeded { deadline_millis } => write!(
                f,
                "verification_deadline_exceeded(deadline_millis={deadline_millis})"
            ),
            Self::RevocationCheckUnavailable { os_error_code } => write!(
                f,
                "revocation_check_unavailable(os_error_code={os_error_code})"
            ),
        }
    }
}

impl PartialEq for AuthenticodeVerifierError {
    fn eq(&self, other: &Self) -> bool {
        self.failure == other.failure
            && tickets_equal(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for AuthenticodeVerifierError {}

impl PartialEq for AuthenticodeVerifierErrorTicketSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_ticket == other.error_without_ticket
            && tickets_equal(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for AuthenticodeVerifierErrorTicketSplit {}

impl Debug for AuthenticodeVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket_form()
            .map(|form| form.to_string());
        f.debug_struct("AuthenticodeVerifierError")
            .field("package", &"adapter-artifact-verifier-authenticode")
            .field("verifier", &ArtifactVerifierIdentifier::Authenticode.name())
            .field("disposition", &self.disposition().name())
            .field("recovery_action", &self.recovery_action().name())
            .field("failure", &self.failure)
            .field("unconsumed_single_use_ticket_form", &ticket_form)
            .finish()
    }
}

impl Display for AuthenticodeVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "adapter-artifact-verifier-authenticode {} on {}",
            self.disposition().name(),
            ArtifactVerifierIdentifier::Authenticode.name(),
        )?;
        match self.unconsumed_single_use_ticket_form() {
            Some(ticket_form) => write!(f, " (ticket_form={ticket_form}): ")?,
            None => write!(f, " (ticket_form=none): ")?,
        }
        write!(
            f,
            "{} [recovery={}]",
            self.failure,
            self.recovery_action().name(),
        )
    }
}

impl Error for AuthenticodeVerifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.failure {
            AuthenticodeVerifierFailure::DeclarationPolicyViolation(violation) => Some(violation),
            AuthenticodeVerifierFailure::DeclarationReceiptInvalid(inner) => Some(inner),
            AuthenticodeVerifierFailure::SingleUseTicketRefused(inner) => Some(inner),
            AuthenticodeVerifierFailure::TargetPlatformMismatch { .. }
            | AuthenticodeVerifierFailure::ArtifactRoleOrChannelMismatch { .. }
            | AuthenticodeVerifierFailure::DowngradeRefused { .. }
            | AuthenticodeVerifierFailure::ArtifactPayloadCeilingExceeded { .. }
            | AuthenticodeVerifierFailure::SignatureOrProvenanceCeilingExceeded { .. }
            | AuthenticodeVerifierFailure::ArtifactDigestMismatch
            | AuthenticodeVerifierFailure::CrossSlotBindingMismatch { .. }
            | AuthenticodeVerifierFailure::UntrustedOrRevokedSigner { .. }
            | AuthenticodeVerifierFailure::Pkcs7StructureInvalid { .. }
            | AuthenticodeVerifierFailure::CountersignatureTimestampInvalid { .. }
            | AuthenticodeVerifierFailure::WinVerifyTrustRefused { .. }
            | AuthenticodeVerifierFailure::HostPlatformNotWindows
            | AuthenticodeVerifierFailure::TrustProviderUnavailable { .. }
            | AuthenticodeVerifierFailure::VerificationDeadlineExceeded { .. }
            | AuthenticodeVerifierFailure::RevocationCheckUnavailable { .. } => None,
        }
    }
}
