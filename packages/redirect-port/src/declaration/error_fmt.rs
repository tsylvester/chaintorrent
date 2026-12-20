//! Secret-free `Display` and `std::error::Error` source-chain implementations for [`super::RedirectDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::RedirectDeclarationError;

impl Display for RedirectDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(error) => write!(f, "secret wrapper error: {error}"),
            Self::SingleUseWrapper(error) => write!(f, "single-use wrapper error: {error}"),
            Self::IdempotencyPrimitive(error) => {
                write!(f, "idempotency primitive error: {error}")
            }
            Self::DeploymentIdentity(error) => write!(f, "deployment identity error: {error}"),
            Self::MerkleCommitment(error) => write!(f, "merkle commitment error: {error}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name {unrecognized_name:?}",
                domain.name()
            ),
            Self::UnknownIdentifierTag { domain, tag } => {
                write!(f, "unrecognized {} identifier tag {tag}", domain.name())
            }
            Self::PrivilegedOrZeroLoopbackPort { port } => {
                write!(f, "loopback port {port} is zero or privileged (< 1024)")
            }
            Self::PassthroughCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "preserved passthrough scope count {actual_count} exceeds maximum {max_count}"
            ),
            Self::PresenceNonceLengthOutOfBounds {
                declared_byte_length,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "presence confirmation nonce byte length {declared_byte_length} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::InvalidPresenceNonceDescriptor { actual_descriptor } => write!(
                f,
                "single-use descriptor {actual_descriptor} is not a public presence-confirmation nonce"
            ),
            Self::InvalidPresentMerkleRootForm { actual_form } => write!(
                f,
                "merkle root form {actual_form:?} is not a present plaintext configuration commitment"
            ),
            Self::ScopeDisallowsDirectoryRoot { scope } => write!(
                f,
                "redirect scope {} disallows a directory-root commitment",
                scope.name()
            ),
            Self::ScopeRequiresDirectoryRoot { scope } => write!(
                f,
                "redirect scope {} requires a directory-root commitment",
                scope.name()
            ),
            Self::ConsentFormDisallowedForOperation {
                operation,
                consent_form,
            } => write!(
                f,
                "consent slot form {consent_form:?} is disallowed for operation {}",
                operation.name()
            ),
            Self::NonIrreversibleDeclaration => {
                f.write_str("redirect member declaration must perform an irreversible host effect")
            }
            Self::UnsupportedFinalityMode { finality_mode } => write!(
                f,
                "redirect member declaration requires compensable finality, not {}",
                finality_mode.name()
            ),
            Self::EmptyAcceptedSet { domain } => write!(
                f,
                "redirect member declaration accepted set for {} cannot be empty",
                domain.name()
            ),
            Self::IncompleteCohesiveOperationSet { missing_operation } => write!(
                f,
                "redirect member declaration omits cohesive operation {}",
                missing_operation.name()
            ),
            Self::IncompleteRequiredRelationSet { missing_relation } => write!(
                f,
                "redirect member declaration omits required cross-slot relation {}",
                missing_relation.name()
            ),
            Self::IncompatibleAcceptedTargetBindings { scope } => write!(
                f,
                "redirect scope {} admits none of the declared target binding kinds",
                scope.name()
            ),
            Self::InvertedPresenceNonceBounds {
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "presence nonce byte bounds are inverted: min {min_bytes} > max {max_bytes}"
            ),
            Self::PostAdmissionRefusalRequired => f.write_str(
                "redirect member declaration must allow post-admission refusal for host drift and permissions",
            ),
            Self::ScopedBindingFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "scoped binding form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::ConsentSlotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "consent slot form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::BackupSnapshotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "backup snapshot form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::ScopeFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "scope form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::LoopbackPortMismatch {
                expected_port,
                actual_port,
            } => write!(
                f,
                "loopback port mismatch: expected {}, got {}",
                expected_port.get(),
                actual_port.get()
            ),
            Self::UnexpectedPriorSnapshotForApply => {
                f.write_str("backup_and_apply transition cannot carry a prior backup snapshot")
            }
            Self::MissingPriorSnapshotForTransition { operation } => write!(
                f,
                "redirect operation {} requires a prior backup snapshot",
                operation.name()
            ),
            Self::InvalidPriorSnapshotLifecycleForOperation {
                operation,
                lifecycle_state,
            } => write!(
                f,
                "prior backup snapshot lifecycle state {} is disallowed for operation {}",
                lifecycle_state.name(),
                operation.name()
            ),
            Self::TranscriptLengthOverflow => {
                f.write_str("checked integer arithmetic overflow while framing fingerprint transcript")
            }
            Self::ExecutionScopeDisallowedForOperation {
                operation,
                scope_kind,
            } => write!(
                f,
                "execution idempotency scope {} is disallowed for operation {}",
                scope_kind.name(),
                operation.name()
            ),
            Self::OutputOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "output operation mismatch: expected {}, got {}",
                expected_operation.name(),
                actual_operation.name()
            ),
        }
    }
}

impl Error for RedirectDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(error) => Some(error),
            Self::SingleUseWrapper(error) => Some(error),
            Self::IdempotencyPrimitive(error) => Some(error),
            Self::DeploymentIdentity(error) => Some(error),
            Self::MerkleCommitment(error) => Some(error),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownIdentifierTag { .. }
            | Self::PrivilegedOrZeroLoopbackPort { .. }
            | Self::PassthroughCountExceedsMaximum { .. }
            | Self::PresenceNonceLengthOutOfBounds { .. }
            | Self::InvalidPresenceNonceDescriptor { .. }
            | Self::InvalidPresentMerkleRootForm { .. }
            | Self::ScopeDisallowsDirectoryRoot { .. }
            | Self::ScopeRequiresDirectoryRoot { .. }
            | Self::ConsentFormDisallowedForOperation { .. }
            | Self::NonIrreversibleDeclaration
            | Self::UnsupportedFinalityMode { .. }
            | Self::EmptyAcceptedSet { .. }
            | Self::IncompleteCohesiveOperationSet { .. }
            | Self::IncompleteRequiredRelationSet { .. }
            | Self::IncompatibleAcceptedTargetBindings { .. }
            | Self::InvertedPresenceNonceBounds { .. }
            | Self::PostAdmissionRefusalRequired
            | Self::ScopedBindingFormMismatch { .. }
            | Self::ConsentSlotFormMismatch { .. }
            | Self::BackupSnapshotFormMismatch { .. }
            | Self::ScopeFormMismatch { .. }
            | Self::LoopbackPortMismatch { .. }
            | Self::UnexpectedPriorSnapshotForApply
            | Self::MissingPriorSnapshotForTransition { .. }
            | Self::InvalidPriorSnapshotLifecycleForOperation { .. }
            | Self::TranscriptLengthOverflow
            | Self::ExecutionScopeDisallowedForOperation { .. }
            | Self::OutputOperationMismatch { .. } => None,
        }
    }
}
