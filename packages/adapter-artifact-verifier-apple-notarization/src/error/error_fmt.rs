//! Outer `PartialEq`/`Eq`, secret-free `Debug` and `Display` formatting, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use artifact_verifier_port::declaration::ArtifactReleaseVersion;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::APPLE_NOTARIZATION_VERIFIER_IDENTIFIER;

use super::interface::{
    AppleNotarizationErrorAdmissionError, AppleNotarizationFailureDetail,
    AppleNotarizationVerifierError, AppleNotarizationVerifierErrorTicketSplit,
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

fn fmt_release_version(version: ArtifactReleaseVersion, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(
        f,
        "{}.{}.{}+{}",
        version.major(),
        version.minor(),
        version.patch(),
        version.build_sequence()
    )
}

impl Display for AppleNotarizationFailureDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ArtifactSha512DigestMismatch => {
                write!(f, "artifact SHA-512 digest mismatch")
            }
            Self::ArtifactByteLengthExceedsCeiling {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "artifact byte length {actual_bytes} exceeds ceiling {max_bytes}"
            ),
            Self::SignatureBundleExceedsCeiling {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "signature bundle byte length {actual_bytes} exceeds ceiling {max_bytes}"
            ),
            Self::NotarizationTicketExceedsCeiling {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "notarization ticket byte length {actual_bytes} exceeds ceiling {max_bytes}"
            ),
            Self::MalformedAppleNotarizedTicket => {
                write!(f, "malformed Apple notarized ticket payload")
            }
            Self::MalformedStapledNotarizationReceipt => {
                write!(f, "malformed stapled notarization receipt payload")
            }
            Self::ProvenanceBundleDigestMismatch => {
                write!(f, "provenance bundle digest mismatch")
            }
            Self::UnsupportedTargetOs { target_os } => {
                write!(f, "unsupported target OS {}", target_os.name())
            }
            Self::UnsupportedTargetArchitecture { target_arch } => {
                write!(f, "unsupported target architecture {}", target_arch.name())
            }
            Self::ArtifactRoleMismatch {
                expected_role,
                actual_role,
            } => write!(
                f,
                "artifact role mismatch (expected {}, got {})",
                expected_role.name(),
                actual_role.name()
            ),
            Self::UpdateChannelMismatch {
                expected_channel,
                actual_channel,
            } => write!(
                f,
                "update channel mismatch (expected {}, got {})",
                expected_channel.name(),
                actual_channel.name()
            ),
            Self::ReleaseVersionDowngradeRefused {
                installed_floor,
                candidate_version,
                policy,
            } => {
                write!(f, "release version downgrade refused (floor=")?;
                fmt_release_version(*installed_floor, f)?;
                write!(f, ", candidate=")?;
                fmt_release_version(*candidate_version, f)?;
                write!(f, ", policy={})", policy.name())
            }
            Self::CompatibilitySuiteDigestMismatch => {
                write!(f, "compatibility suite digest mismatch")
            }
            Self::UntrustedSignerKey => write!(f, "untrusted signing key"),
            Self::SignerKeyRevoked => write!(f, "signing key revoked"),
            Self::SignerTimestampRejected { decision } => {
                write!(f, "signer timestamp rejected ({})", decision.name())
            }
            Self::SignerCommitmentMismatch => write!(f, "signer key commitment mismatch"),
            Self::RotationAnchorPolicyUnsatisfied { required_policy } => write!(
                f,
                "rotation anchor policy unsatisfied (required {})",
                required_policy.name()
            ),
            Self::UnexpectedSignedBundleForm { actual_form } => {
                write!(f, "unexpected signed bundle form {}", actual_form.name())
            }
            Self::UnexpectedProvenanceForm { actual_form } => {
                write!(f, "unexpected provenance form {}", actual_form.name())
            }
            Self::DeveloperIdSignatureInvalid => {
                write!(f, "Apple Developer ID signature invalid")
            }
            Self::StapledNotarizationTicketInvalid => {
                write!(f, "Apple stapled notarization ticket invalid")
            }
            Self::SingleUseTicketPolicyUnsatisfied { required_policy } => write!(
                f,
                "single-use ticket policy unsatisfied (required {})",
                required_policy.name()
            ),
            Self::DeclarationBoundary(err) => write!(f, "declaration boundary error: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive error: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper error: {err}"),
            Self::SecurityFrameworkBoundary { reason, os_status } => match os_status {
                Some(code) => write!(
                    f,
                    "Security.framework boundary failure (reason={}, os_status={code})",
                    reason.name()
                ),
                None => write!(
                    f,
                    "Security.framework boundary failure (reason={}, os_status=none)",
                    reason.name()
                ),
            },
        }
    }
}

impl Display for AppleNotarizationErrorAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized adapter-artifact-verifier-apple-notarization/error {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid adapter-artifact-verifier-apple-notarization/error {} u8 wire code {wire_code}",
                domain.name()
            ),
        }
    }
}

impl Error for AppleNotarizationErrorAdmissionError {}

impl PartialEq for AppleNotarizationVerifierError {
    fn eq(&self, other: &Self) -> bool {
        self.detail == other.detail
            && tickets_equal(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for AppleNotarizationVerifierError {}

impl PartialEq for AppleNotarizationVerifierErrorTicketSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_ticket == other.error_without_ticket
            && tickets_equal(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for AppleNotarizationVerifierErrorTicketSplit {}

impl Debug for AppleNotarizationVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket_form()
            .map(|form| form.to_string());
        let detail_text = self.detail.to_string();
        f.debug_struct("AppleNotarizationVerifierError")
            .field("package", &"adapter-artifact-verifier-apple-notarization")
            .field("verifier", &APPLE_NOTARIZATION_VERIFIER_IDENTIFIER.name())
            .field("category", &self.category().name())
            .field("disposition", &self.disposition().name())
            .field("recovery_action", &self.recovery_action().name())
            .field("detail", &detail_text)
            .field("unconsumed_single_use_ticket_form", &ticket_form)
            .finish()
    }
}

impl Display for AppleNotarizationVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "adapter-artifact-verifier-apple-notarization {} {} ({})",
            APPLE_NOTARIZATION_VERIFIER_IDENTIFIER.name(),
            self.disposition().name(),
            self.category().name(),
        )?;
        match self.unconsumed_single_use_ticket_form() {
            Some(ticket_form) => write!(f, " [ticket_form={ticket_form}]")?,
            None => write!(f, " [ticket_form=none]")?,
        }
        write!(
            f,
            ": {} (recovery_action={})",
            self.detail,
            self.recovery_action().name()
        )
    }
}

impl Error for AppleNotarizationVerifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.detail.inner_source()
    }
}
