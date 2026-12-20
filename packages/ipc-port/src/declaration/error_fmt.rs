//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::IpcDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::IpcDeclarationError;

impl Display for IpcDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(f, "unknown identifier name in domain {}", domain.name())
            }
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unknown wire code {wire_code} in domain {}",
                    domain.name()
                )
            }
            Self::EmptyEncodedBytes => write!(f, "encoded canonical product bytes cannot be empty"),
            Self::UnsupportedEncodingVersion { version_tag } => {
                write!(f, "unsupported ipc encoding version tag {version_tag}")
            }
            Self::TruncatedEncoding {
                expected_min_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated canonical encoding: expected at least {expected_min_bytes} bytes, got {actual_bytes}"
            ),
            Self::TrailingBytes {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "trailing bytes past canonical encoding: expected {expected_bytes} bytes, got {actual_bytes}"
            ),
            Self::InvalidBooleanFlag { flag_byte } => {
                write!(f, "invalid canonical boolean wire flag {flag_byte}")
            }
            Self::EmptyFrame => write!(f, "ipc frame length cannot be zero"),
            Self::FrameBoundOutOfRange {
                direction,
                bound_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "{} pre-parse frame bound {bound_bytes} bytes outside [{min_bytes}, {max_bytes}]",
                direction.name()
            ),
            Self::InboundQueueDepthOutOfRange {
                depth,
                min_depth,
                max_depth,
            } => write!(
                f,
                "inbound queue depth {depth} outside [{min_depth}, {max_depth}]"
            ),
            Self::FrameSizeExceedsPreParseBound {
                direction,
                actual_bytes,
                max_bound_bytes,
            } => write!(
                f,
                "{} frame size {actual_bytes} bytes exceeds pre-parse bound {max_bound_bytes} bytes",
                direction.name()
            ),
            Self::PayloadBodyExceedsCeiling {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "frame payload body {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::EmptyEndpointLabel => write!(f, "ipc endpoint label cannot be empty"),
            Self::EndpointLabelExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "ipc endpoint label length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidEndpointLabelByte { byte_index } => {
                write!(f, "invalid ipc endpoint label byte at index {byte_index}")
            }
            Self::EndpointLabelTraversalRefused => {
                write!(
                    f,
                    "ipc endpoint label refused due to path-traversal segment"
                )
            }
            Self::RequestDeadlineOutOfRange {
                deadline_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "ipc request deadline {deadline_millis} ms outside [{min_millis}, {max_millis}]"
            ),
            Self::ControlTokenMaterialKindInvalid { actual_kind } => write!(
                f,
                "control auth token material kind {} must be verification_secret",
                actual_kind.name()
            ),
            Self::ControlTokenLengthOutOfRange {
                declared_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "control auth token length {declared_bytes} bytes outside [{min_bytes}, {max_bytes}]"
            ),
            Self::AuthorityTierExceedsFormMaximum {
                requested_tier,
                max_tier,
            } => write!(
                f,
                "requested authority tier {} exceeds form maximum {}",
                requested_tier.name(),
                max_tier.name()
            ),
            Self::AuthMechanismMismatch { expected, actual } => write!(
                f,
                "auth mechanism mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::AuthMechanismRefusesAuthorityTier { mechanism, tier } => write!(
                f,
                "auth mechanism {} refuses authority tier {}",
                mechanism.name(),
                tier.name()
            ),
            Self::OperationExceedsAuthorityTier {
                operation,
                required_tier,
                actual_tier,
            } => write!(
                f,
                "operation {} requires authority tier {} but caller holds {}",
                operation.name(),
                required_tier.name(),
                actual_tier.name()
            ),
            Self::UnexpectedPrincipalForPackageCaller => {
                write!(
                    f,
                    "package_caller_only form forbids carrying a principal id"
                )
            }
            Self::MissingPrincipalForControlCaller => {
                write!(f, "control principal form requires a principal id")
            }
            Self::PrincipalFormMismatch { expected, actual } => write!(
                f,
                "principal form mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::UnexpectedAuthTokenForMechanism { mechanism } => write!(
                f,
                "auth mechanism {} forbids carrying a secret auth token",
                mechanism.name()
            ),
            Self::MissingAuthTokenForTokenFile => {
                write!(
                    f,
                    "user_only_token_file form requires a memory-only verification_secret token"
                )
            }
            Self::AuthTokenFormMismatch { expected, actual } => write!(
                f,
                "auth token secret form mismatch: expected {expected}, got {actual}"
            ),
            Self::PresenceNonceLengthOutOfRange {
                declared_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "presence nonce length {declared_bytes} bytes outside [{min_bytes}, {max_bytes}]"
            ),
            Self::PresenceTtlOutOfRange {
                ttl_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "presence confirmation ttl {ttl_millis} ms outside [{min_millis}, {max_millis}]"
            ),
            Self::OperationDoesNotRequireLocalPresence { operation } => write!(
                f,
                "operation {} does not require interactive local presence",
                operation.name()
            ),
            Self::PresenceSurfaceMismatch { expected, actual } => write!(
                f,
                "presence confirmation surface mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::ZeroCorrelationId => write!(f, "correlation identifier cannot be all-zero"),
            Self::ZeroPresenceNonce => write!(f, "presence confirmation nonce cannot be all-zero"),
            Self::ZeroNonceDigest => write!(f, "presence receipt nonce digest cannot be all-zero"),
            Self::ZeroTimestamp => write!(f, "unix millisecond timestamp must be nonzero"),
            Self::PresenceExpiryNotAfterIssue {
                issued_at_unix_millis,
                expires_at_unix_millis,
            } => write!(
                f,
                "presence expiry {expires_at_unix_millis} must exceed issue time {issued_at_unix_millis}"
            ),
            Self::PresenceLifetimeExceedsFormTtl {
                actual_ttl_millis,
                max_ttl_millis,
            } => write!(
                f,
                "presence lifetime {actual_ttl_millis} ms exceeds form maximum {max_ttl_millis} ms"
            ),
            Self::ConsentTraceNotRecorded => {
                write!(
                    f,
                    "presence receipt requires consent_trace_recorded to be true"
                )
            }
            Self::PresenceNonceCommitModeRefused { mode } => write!(
                f,
                "presence nonce refuses single-use commit mode {}",
                mode.name()
            ),
            Self::ReceiptFormMismatch { domain } => {
                write!(
                    f,
                    "receipt form descriptor mismatch in domain {}",
                    domain.name()
                )
            }
            Self::FrameDirectionMismatch { expected, actual } => write!(
                f,
                "frame direction mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::IdempotencyKeyNotPermittedForAnyLocalCaller => {
                write!(
                    f,
                    "any_local_caller frame envelopes cannot require an idempotency key"
                )
            }
            Self::IdempotencyKeyPolicyMismatch {
                operation,
                form_requires_key,
            } => write!(
                f,
                "operation {} mutation policy disagrees with form requires_idempotency_key={form_requires_key}",
                operation.name()
            ),
            Self::MissingIdempotencyKeyForMutatingOperation { operation } => write!(
                f,
                "mutating operation {} requires an issue-time stage idempotency key",
                operation.name()
            ),
            Self::UnexpectedIdempotencyKeyForReadOnlyOperation { operation } => write!(
                f,
                "read-only operation {} forbids carrying a stage idempotency key",
                operation.name()
            ),
            Self::IdempotencyKeyCorrelationMismatch => {
                write!(
                    f,
                    "stage idempotency key correlation_id disagrees with frame envelope correlation_id"
                )
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "keyed digest context {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::ArithmeticOverflow => write!(f, "checked integer arithmetic overflow"),
            Self::EmptyOperationSet => write!(f, "allowed_operations set cannot be empty"),
            Self::MissingPresenceSurfaceForEscalation => {
                write!(
                    f,
                    "local-presence escalation requires at least one confirmation surface"
                )
            }
            Self::UnexpectedPresenceSurfaceWithoutEscalation => {
                write!(
                    f,
                    "presence confirmation surfaces are forbidden without local-presence escalation"
                )
            }
            Self::MissingPresenceTtlForEscalation => {
                write!(
                    f,
                    "local-presence escalation requires an interactive presence ttl"
                )
            }
            Self::UnexpectedPresenceTtlWithoutEscalation => {
                write!(
                    f,
                    "presence confirmation ttl is forbidden without local-presence escalation"
                )
            }
            Self::EmptyDeclarationSet { domain } => {
                write!(
                    f,
                    "member declaration set for domain {} cannot be empty",
                    domain.name()
                )
            }
            Self::OutboundFrameFormMustBeOutbound => {
                write!(
                    f,
                    "emitted_outbound_frame_forms entries must carry outbound direction"
                )
            }
            Self::MissingRequiredCrossSlotRelation { relation } => write!(
                f,
                "member declaration omits required cross-slot relation {}",
                relation.name()
            ),
            Self::InvalidInheritanceRule {
                output_slot,
                source_slot,
            } => write!(
                f,
                "invalid slot inheritance rule from {} to {}",
                source_slot.name(),
                output_slot.name()
            ),
            Self::MissingCounteredThreat { threat } => write!(
                f,
                "member declaration omits required XA-09 countered threat {}",
                threat.name()
            ),
            Self::IrreversibleEffectForbiddenOnIpc => {
                write!(
                    f,
                    "ipc-port members cannot declare performs_irreversible_effect=true"
                )
            }
            Self::RuntimeRefusalRequiredOnIpc => {
                write!(
                    f,
                    "ipc-port members must declare can_raise_runtime_refusal=true"
                )
            }
            Self::RefusalCannotFollowNonExistentEffect => {
                write!(
                    f,
                    "ipc-port members cannot declare refusal_can_follow_own_effect=true"
                )
            }
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper error: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
        }
    }
}

impl Error for IpcDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyEncodedBytes
            | Self::UnsupportedEncodingVersion { .. }
            | Self::TruncatedEncoding { .. }
            | Self::TrailingBytes { .. }
            | Self::InvalidBooleanFlag { .. }
            | Self::EmptyFrame
            | Self::FrameBoundOutOfRange { .. }
            | Self::InboundQueueDepthOutOfRange { .. }
            | Self::FrameSizeExceedsPreParseBound { .. }
            | Self::PayloadBodyExceedsCeiling { .. }
            | Self::EmptyEndpointLabel
            | Self::EndpointLabelExceedsMaximum { .. }
            | Self::InvalidEndpointLabelByte { .. }
            | Self::EndpointLabelTraversalRefused
            | Self::RequestDeadlineOutOfRange { .. }
            | Self::ControlTokenMaterialKindInvalid { .. }
            | Self::ControlTokenLengthOutOfRange { .. }
            | Self::AuthorityTierExceedsFormMaximum { .. }
            | Self::AuthMechanismMismatch { .. }
            | Self::AuthMechanismRefusesAuthorityTier { .. }
            | Self::OperationExceedsAuthorityTier { .. }
            | Self::UnexpectedPrincipalForPackageCaller
            | Self::MissingPrincipalForControlCaller
            | Self::PrincipalFormMismatch { .. }
            | Self::UnexpectedAuthTokenForMechanism { .. }
            | Self::MissingAuthTokenForTokenFile
            | Self::AuthTokenFormMismatch { .. }
            | Self::PresenceNonceLengthOutOfRange { .. }
            | Self::PresenceTtlOutOfRange { .. }
            | Self::OperationDoesNotRequireLocalPresence { .. }
            | Self::PresenceSurfaceMismatch { .. }
            | Self::ZeroCorrelationId
            | Self::ZeroPresenceNonce
            | Self::ZeroNonceDigest
            | Self::ZeroTimestamp
            | Self::PresenceExpiryNotAfterIssue { .. }
            | Self::PresenceLifetimeExceedsFormTtl { .. }
            | Self::ConsentTraceNotRecorded
            | Self::PresenceNonceCommitModeRefused { .. }
            | Self::ReceiptFormMismatch { .. }
            | Self::FrameDirectionMismatch { .. }
            | Self::IdempotencyKeyNotPermittedForAnyLocalCaller
            | Self::IdempotencyKeyPolicyMismatch { .. }
            | Self::MissingIdempotencyKeyForMutatingOperation { .. }
            | Self::UnexpectedIdempotencyKeyForReadOnlyOperation { .. }
            | Self::IdempotencyKeyCorrelationMismatch
            | Self::DigestContextExceedsMaximum { .. }
            | Self::ArithmeticOverflow
            | Self::EmptyOperationSet
            | Self::MissingPresenceSurfaceForEscalation
            | Self::UnexpectedPresenceSurfaceWithoutEscalation
            | Self::MissingPresenceTtlForEscalation
            | Self::UnexpectedPresenceTtlWithoutEscalation
            | Self::EmptyDeclarationSet { .. }
            | Self::OutboundFrameFormMustBeOutbound
            | Self::MissingRequiredCrossSlotRelation { .. }
            | Self::InvalidInheritanceRule { .. }
            | Self::MissingCounteredThreat { .. }
            | Self::IrreversibleEffectForbiddenOnIpc
            | Self::RuntimeRefusalRequiredOnIpc
            | Self::RefusalCannotFollowNonExistentEffect => None,
        }
    }
}
