//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`PublisherProofCompositionRefusal`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::PublisherProofCompositionRefusal;

impl Display for PublisherProofCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberBelowMinimumStrength {
                member,
                member_proof_class,
                minimum_proof_class,
            } => write!(
                f,
                "publisher-proof member `{}` (proof class `{}`) falls below required minimum proof class `{}`",
                member.name(),
                member_proof_class.name(),
                minimum_proof_class.name()
            ),
            Self::WeakerFallbackWhileProvenanceAvailable {
                member,
                provenance_availability,
            } => write!(
                f,
                "weaker publisher-proof fallback `{}` is refused while package provenance is `{}`",
                member.name(),
                provenance_availability.name()
            ),
            Self::ValidityWindowExceedsMemberLimit {
                member,
                requested_seconds,
                member_max_seconds,
            } => write!(
                f,
                "requested proof validity window {requested_seconds}s exceeds publisher-proof member `{}` limit {member_max_seconds}s",
                member.name()
            ),
            Self::EvidenceProofClassMismatch {
                slot,
                member,
                expected_proof_class,
                actual_proof_class,
            } => write!(
                f,
                "slot `{}` for member `{}` expects proof class `{}`, found `{}`",
                slot.name(),
                member.name(),
                expected_proof_class.name(),
                actual_proof_class.name()
            ),
            Self::EvidencePurposeMismatch {
                slot,
                expected_purpose,
                actual_purpose,
                expected_authority_posture,
                actual_authority_posture,
            } => write!(
                f,
                "slot `{}` expects purpose `{}` (`{}`), found `{}` (`{}`)",
                slot.name(),
                expected_purpose.name(),
                expected_authority_posture.name(),
                actual_purpose.name(),
                actual_authority_posture.name()
            ),
            Self::EvidencePrincipalFormMismatch {
                slot,
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "slot `{}` expects principal form `{}`, found `{}`",
                slot.name(),
                expected_principal_form.name(),
                actual_principal_form.name()
            ),
            Self::UndeclaredEvidenceForm {
                slot,
                member,
                evidence_form,
            } => write!(
                f,
                "slot `{}` evidence form `{}` (`{}`/`{}`) is not declared by member `{}`",
                slot.name(),
                evidence_form.variant_name(),
                evidence_form.purpose().name(),
                evidence_form.principal_form().name(),
                member.name()
            ),
        }
    }
}

impl Error for PublisherProofCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MemberBelowMinimumStrength { .. }
            | Self::WeakerFallbackWhileProvenanceAvailable { .. }
            | Self::ValidityWindowExceedsMemberLimit { .. }
            | Self::EvidenceProofClassMismatch { .. }
            | Self::EvidencePurposeMismatch { .. }
            | Self::EvidencePrincipalFormMismatch { .. }
            | Self::UndeclaredEvidenceForm { .. } => None,
        }
    }
}
