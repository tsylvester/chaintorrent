//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::OperatorEscalationDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::OperatorEscalationDeclarationError;

impl Display for OperatorEscalationDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper refusal: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive refusal: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity refusal: {err}"),
            Self::MerkleCommitment(err) => write!(f, "merkle commitment refusal: {err}"),
            Self::KeyCommitment(err) => write!(f, "key commitment refusal: {err}"),
            Self::CredentialForms(err) => write!(f, "credential forms refusal: {err}"),
            Self::IntentAndVoucherForms(err) => {
                write!(f, "intent and voucher forms refusal: {err}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::EmptyAcceptedAlertForms => {
                write!(
                    f,
                    "member declaration must accept at least one incident alert form"
                )
            }
            Self::CrossSlotRelationUnsupportedForSingleSlotFamily => {
                write!(
                    f,
                    "cross-slot relation unsupported on single-slot operator-escalation-port"
                )
            }
            Self::InnerFamilySelectionsForbiddenOnLeafPort => {
                write!(
                    f,
                    "inner family selections forbidden on leaf operator-escalation-port"
                )
            }
            Self::IrreversibleSideEffectRequired => {
                write!(
                    f,
                    "operator-escalation-port declaration must mark irreversible side effect"
                )
            }
            Self::NonResumableFinalityMode { attempted_mode } => write!(
                f,
                "operator-escalation-port requires resumable finality mode (attempted {})",
                attempted_mode.name()
            ),
            Self::RefusalAfterOwnEffectForbiddenForResumableFinality => {
                write!(
                    f,
                    "post-effect refusal forbidden under resumable finality mode"
                )
            }
            Self::AlertFormViewMismatch {
                declared_form,
                view_form,
            } => write!(
                f,
                "alert form mismatch between declared {} and view {}",
                declared_form.name(),
                view_form.name()
            ),
            Self::AlertReceiptFormMismatch {
                accepted_form,
                actual_form,
            } => write!(
                f,
                "alert receipt form mismatch (accepted {}, actual {})",
                accepted_form.name(),
                actual_form.name()
            ),
            Self::AcknowledgementReceiptFormMismatch {
                accepted_form,
                actual_form,
            } => write!(
                f,
                "acknowledgement receipt form mismatch (accepted {}, actual {})",
                accepted_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleIdempotencyScopeForIncident {
                incident_kind,
                scope_kind,
            } => write!(
                f,
                "idempotency scope {} incompatible with incident {}",
                scope_kind.name(),
                incident_kind.name()
            ),
            Self::EscalationTimestampPrecedesIssueTime {
                issued_at_unix_millis,
                actual_unix_millis,
            } => write!(
                f,
                "timestamp {actual_unix_millis} precedes key issue time {issued_at_unix_millis}"
            ),
            Self::AttemptCountOutOfBounds {
                attempt_count,
                min_attempts,
                max_attempts,
            } => write!(
                f,
                "attempt count {attempt_count} outside [{min_attempts}, {max_attempts}]"
            ),
            Self::IncompatibleDurableJobStateForIncident {
                incident_kind,
                durable_job_state,
            } => write!(
                f,
                "durable job state {} incompatible with incident {}",
                durable_job_state.name(),
                incident_kind.name()
            ),
            Self::MemoryOnlyCustodySecretForbidden { material_kind } => write!(
                f,
                "memory-only secret material {} forbidden in escalation custody summary",
                material_kind.name()
            ),
            Self::CustodiedSecretByteLengthOutOfBounds {
                declared_byte_length,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "custodied secret declared byte length {declared_byte_length} outside [{min_bytes}, {max_bytes}]"
            ),
            Self::CustodiedSingleUseByteLengthOutOfBounds {
                declared_byte_length,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "custodied single-use declared byte length {declared_byte_length} outside [{min_bytes}, {max_bytes}]"
            ),
            Self::ProtocolChainNamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "protocol chain namespace mismatch (expected {}, actual {})",
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::ProtocolPrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "protocol principal form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ProtocolEntitlementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "protocol entitlement form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::InvalidRotationReplayWitness {
                replay_mode,
                rotation_counter,
            } => write!(
                f,
                "invalid anchor key rotation witness (mode {}, counter {rotation_counter})",
                replay_mode.name()
            ),
            Self::EmptyCompensationTrail => {
                write!(
                    f,
                    "compensation-failure alert requires at least one compensation step"
                )
            }
            Self::CompensationTrailExceedsMaximum {
                actual_steps,
                max_steps,
            } => write!(
                f,
                "compensation trail step count {actual_steps} exceeds maximum {max_steps}"
            ),
            Self::InvalidCompensationStepScope { scope_kind } => write!(
                f,
                "compensation step requires saga_compensation scope (got {})",
                scope_kind.name()
            ),
            Self::CompensationStepCorrelationMismatch => {
                write!(
                    f,
                    "compensation step correlation_id disagrees with alert key"
                )
            }
            Self::EmptyProductEncoding => {
                write!(f, "empty product encoding lacks leading version wire byte")
            }
            Self::ProductEncodingExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "product encoding length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported operator-escalation encoding version {wire_code}"
                )
            }
            Self::TruncatedCanonicalFrame {
                expected_min_bytes,
                remaining_bytes,
            } => write!(
                f,
                "truncated canonical frame (expected >= {expected_min_bytes}B, remaining {remaining_bytes}B)"
            ),
            Self::MalformedCanonicalOptionTag { tag_value } => {
                write!(f, "malformed canonical option tag {tag_value}")
            }
            Self::MalformedSecretMaterialTag { tag_value } => {
                write!(f, "malformed secret material tag {tag_value}")
            }
            Self::MalformedSingleUseFormTag { tag_value } => {
                write!(f, "malformed single-use form tag {tag_value}")
            }
            Self::MalformedPublicSingleUseMaterialTag { tag_value } => {
                write!(f, "malformed public single-use material tag {tag_value}")
            }
            Self::MalformedMerkleObjectRoleWireCode { wire_code } => {
                write!(f, "malformed merkle object role wire code {wire_code}")
            }
            Self::MalformedReplayWitnessTag { tag_value } => {
                write!(f, "malformed replay witness tag {tag_value}")
            }
            Self::MalformedCanonicalUtf8 { byte_length } => {
                write!(f, "malformed canonical UTF-8 slice ({byte_length} bytes)")
            }
            Self::TrailingCanonicalBytes { trailing_bytes } => {
                write!(
                    f,
                    "trailing unconsumed canonical bytes ({trailing_bytes} bytes)"
                )
            }
            Self::CanonicalLengthArithmeticOverflow => {
                write!(f, "canonical frame byte-length arithmetic overflow")
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "digest transcript length overflow (context {context_bytes}B, encoding {encoding_bytes}B)"
            ),
        }
    }
}

impl Error for OperatorEscalationDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::KeyCommitment(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::IntentAndVoucherForms(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyAcceptedAlertForms
            | Self::CrossSlotRelationUnsupportedForSingleSlotFamily
            | Self::InnerFamilySelectionsForbiddenOnLeafPort
            | Self::IrreversibleSideEffectRequired
            | Self::NonResumableFinalityMode { .. }
            | Self::RefusalAfterOwnEffectForbiddenForResumableFinality
            | Self::AlertFormViewMismatch { .. }
            | Self::AlertReceiptFormMismatch { .. }
            | Self::AcknowledgementReceiptFormMismatch { .. }
            | Self::IncompatibleIdempotencyScopeForIncident { .. }
            | Self::EscalationTimestampPrecedesIssueTime { .. }
            | Self::AttemptCountOutOfBounds { .. }
            | Self::IncompatibleDurableJobStateForIncident { .. }
            | Self::MemoryOnlyCustodySecretForbidden { .. }
            | Self::CustodiedSecretByteLengthOutOfBounds { .. }
            | Self::CustodiedSingleUseByteLengthOutOfBounds { .. }
            | Self::ProtocolChainNamespaceMismatch { .. }
            | Self::ProtocolPrincipalFormMismatch { .. }
            | Self::ProtocolEntitlementFormMismatch { .. }
            | Self::InvalidRotationReplayWitness { .. }
            | Self::EmptyCompensationTrail
            | Self::CompensationTrailExceedsMaximum { .. }
            | Self::InvalidCompensationStepScope { .. }
            | Self::CompensationStepCorrelationMismatch
            | Self::EmptyProductEncoding
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::UnsupportedEncodingVersion { .. }
            | Self::TruncatedCanonicalFrame { .. }
            | Self::MalformedCanonicalOptionTag { .. }
            | Self::MalformedSecretMaterialTag { .. }
            | Self::MalformedSingleUseFormTag { .. }
            | Self::MalformedPublicSingleUseMaterialTag { .. }
            | Self::MalformedMerkleObjectRoleWireCode { .. }
            | Self::MalformedReplayWitnessTag { .. }
            | Self::MalformedCanonicalUtf8 { .. }
            | Self::TrailingCanonicalBytes { .. }
            | Self::CanonicalLengthArithmeticOverflow
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. } => None,
        }
    }
}
