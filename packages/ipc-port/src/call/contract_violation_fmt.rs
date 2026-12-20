//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::IpcContractViolation`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::IpcContractViolation;

impl Display for IpcContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroSampleCount => {
                write!(f, "ipc contract runner requires sample_count_per_form >= 1")
            }
            Self::ZeroObservedTimestamp => {
                write!(
                    f,
                    "ipc contract fixture requires observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS"
                )
            }
            Self::InstallingPrincipalForm {
                expected_form,
                actual_form,
            } => write!(
                f,
                "ipc contract fixture installing principal form mismatch: expected {}, actual {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::FingerprintDigestKeyForm { actual_form } => write!(
                f,
                "ipc contract fixture fingerprint_digest_key must carry verification_secret material, got {}",
                actual_form
            ),
            Self::MissingControlAuthToken { expected_form } => write!(
                f,
                "ipc contract fixture missing or mismatched control_auth_token for {}",
                expected_form
            ),
            Self::UnregisteredMember { member_id } => write!(
                f,
                "ipc contract target member {} is not registered in deps.members",
                member_id.name()
            ),
            Self::NoAcceptedFormCombinations { member_id } => write!(
                f,
                "ipc contract declaration for member {} yielded zero accepted input form combinations",
                member_id.name()
            ),
            Self::SampleEncoding { member_id, source } => write!(
                f,
                "ipc contract sample encoding failed for member {}: {source}",
                member_id.name()
            ),
            Self::AcceptanceRefusedValidCombination { member_id, refusal } => write!(
                f,
                "accept_ipc_forms refused valid declared combination for member {}: {refusal}",
                member_id.name()
            ),
            Self::AcceptanceAdmittedInvalidCombination { member_id } => write!(
                f,
                "accept_ipc_forms admitted invalid descriptor or cross-slot combination for member {}",
                member_id.name()
            ),
            Self::BoundCheck { member_id, domain } => write!(
                f,
                "ipc contract bound check failed for member {} in domain {}",
                member_id.name(),
                domain.name()
            ),
            Self::CallRejectedAcceptedInput { member_id, source } => write!(
                f,
                "call_ipc rejected accepted input for member {}: {source}",
                member_id.name()
            ),
            Self::CallAdmittedInvalidInput {
                member_id,
                operation,
            } => write!(
                f,
                "call_ipc admitted invalid input for member {} operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::OutboundFrameConformance {
                member_id,
                expected_form,
                actual_form,
            } => write!(
                f,
                "outbound frame form mismatch for member {}: expected {}, actual {}",
                member_id.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::OutboundReceiptDecode { member_id, source } => write!(
                f,
                "outbound frame receipt decode failed for member {}: {source}",
                member_id.name()
            ),
            Self::OutboundEnvelopeSemantics {
                member_id,
                operation,
            } => write!(
                f,
                "outbound frame semantics disagreed with request for member {} operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::PresenceOutcome {
                member_id,
                operation,
            } => write!(
                f,
                "presence confirmation outcome disagreed with request for member {} operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::PresenceReceiptDecode { member_id, source } => write!(
                f,
                "presence receipt decode failed for member {}: {source}",
                member_id.name()
            ),
            Self::PresenceCommitReceipt {
                member_id,
                expected_single_use_form,
                actual_single_use_form,
                actual_commit_mode,
            } => write!(
                f,
                "presence single-use commit receipt mismatch for member {}: expected {}, actual {}, commit_mode {}",
                member_id.name(),
                expected_single_use_form.scope().name(),
                actual_single_use_form.scope().name(),
                actual_commit_mode.name()
            ),
            Self::RefusalDisposition {
                member_id,
                expected,
                actual,
            } => write!(
                f,
                "pre-effect refusal disposition mismatch for member {}: expected {}, actual {}",
                member_id.name(),
                expected.name(),
                actual.name()
            ),
            Self::MissingRecoveredControlPrincipal { member_id } => write!(
                f,
                "pre-effect refusal for member {} omitted or altered unconsumed caller control_principal",
                member_id.name()
            ),
            Self::MissingRecoveredPresenceNonce { member_id } => write!(
                f,
                "pre-effect refusal for member {} omitted, altered, or consumed unconsumed presence_nonce",
                member_id.name()
            ),
        }
    }
}

impl Error for IpcContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SampleEncoding { source, .. }
            | Self::OutboundReceiptDecode { source, .. }
            | Self::PresenceReceiptDecode { source, .. } => Some(source),
            Self::AcceptanceRefusedValidCombination { refusal, .. } => Some(refusal),
            Self::CallRejectedAcceptedInput { source, .. } => Some(source.as_ref()),
            Self::ZeroSampleCount
            | Self::ZeroObservedTimestamp
            | Self::InstallingPrincipalForm { .. }
            | Self::FingerprintDigestKeyForm { .. }
            | Self::MissingControlAuthToken { .. }
            | Self::UnregisteredMember { .. }
            | Self::NoAcceptedFormCombinations { .. }
            | Self::AcceptanceAdmittedInvalidCombination { .. }
            | Self::BoundCheck { .. }
            | Self::CallAdmittedInvalidInput { .. }
            | Self::OutboundFrameConformance { .. }
            | Self::OutboundEnvelopeSemantics { .. }
            | Self::PresenceOutcome { .. }
            | Self::PresenceCommitReceipt { .. }
            | Self::RefusalDisposition { .. }
            | Self::MissingRecoveredControlPrincipal { .. }
            | Self::MissingRecoveredPresenceNonce { .. } => None,
        }
    }
}
