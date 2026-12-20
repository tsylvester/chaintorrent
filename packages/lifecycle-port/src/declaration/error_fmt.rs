//! Secret-free `Display` and `Error::source` implementations for [`super::LifecycleDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::LifecycleDeclarationError;

impl Display for LifecycleDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper error: {inner}"),
            Self::IdempotencyPrimitive(inner) => write!(f, "idempotency primitive error: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::MerkleCommitment(inner) => write!(f, "merkle commitment error: {inner}"),
            Self::EmptyProductEncoding => f.write_str("lifecycle product encoding must not be empty"),
            Self::EncodedFrameExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "lifecycle product encoded frame length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported lifecycle encoding version wire code {wire_code}"
            ),
            Self::InvalidEncodedFrameLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "lifecycle product frame length {actual_bytes} disagrees with expected {expected_bytes} bytes"
            ),
            Self::NonCanonicalBooleanByte { byte } => {
                write!(f, "non-canonical lifecycle boolean byte {byte}")
            }
            Self::NonCanonicalUnitNamePadding => {
                f.write_str("lifecycle unit name slot contains non-zero trailing padding bytes")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling {unrecognized_name:?}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown {} wire code {wire_code}",
                domain.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "lifecycle digest context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "lifecycle digest transcript length overflow for context {context_bytes} and encoding {encoding_bytes}"
            ),
            Self::InvalidUnitName { byte_length } => write!(
                f,
                "invalid lifecycle unit name of {byte_length} bytes"
            ),
            Self::LeaseTtlOutOfBounds { lease_ttl_millis } => write!(
                f,
                "lifecycle lock lease TTL {lease_ttl_millis} ms is outside admitted bounds"
            ),
            Self::OperationDeadlineOutOfBounds {
                operation_deadline_millis,
            } => write!(
                f,
                "lifecycle operation deadline {operation_deadline_millis} ms is outside admitted bounds"
            ),
            Self::ZeroConfirmationNonce => {
                f.write_str("lifecycle authorization confirmation nonce must not be all zeros")
            }
            Self::ZeroTimestamp => {
                f.write_str("lifecycle issue or observation timestamp must be at least 1 ms")
            }
            Self::CommandFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "lifecycle command form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::AuthorizationFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "lifecycle authorization form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::OutcomeFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "lifecycle outcome form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::UnsupportedBinaryMerkleRootForm { actual_form } => write!(
                f,
                "daemon binary commitment must use PlaintextPublic MerkleRootForm, got {actual_form:?}"
            ),
            Self::InstalledServiceMissingBinaryCommitment { registration_state } => write!(
                f,
                "installed daemon service state {} requires an active binary commitment",
                registration_state.name()
            ),
            Self::NotInstalledServiceCarriesBinaryCommitment => f.write_str(
                "not_installed daemon service outcome must not carry an active binary commitment",
            ),
            Self::UnexpectedOutcomeSlotCustodyMode { actual_mode } => write!(
                f,
                "lifecycle settled output slot requires public_multi_use custody mode, got {}",
                actual_mode.name()
            ),
            Self::AuthorizationCommandRelationMismatch => f.write_str(
                "single-use lifecycle authorization disagrees with companion command principal, unit name, or fencing floor",
            ),
            Self::ResumableFinalityForbidsPostEffectRefusal => f.write_str(
                "resumable lifecycle finality forbids may_follow_own_effect refusal posture",
            ),
            Self::InconsistentPostAdmissionRefusalDeclaration => f.write_str(
                "compensable may_follow_own_effect refusal posture requires can_refuse_after_admission == true",
            ),
            Self::InspectionOperationForbidsFinalityMode { operation } => write!(
                f,
                "read-only lifecycle inspection operation {} forbids declaring a finality mode",
                operation.name()
            ),
            Self::InspectionOperationForbidsAuthorizationSlot { operation } => write!(
                f,
                "read-only lifecycle inspection operation {} forbids requiring an authorization slot",
                operation.name()
            ),
            Self::MutatingOperationRequiresFinalityMode { operation } => write!(
                f,
                "mutating lifecycle operation {} requires an explicit finality mode",
                operation.name()
            ),
            Self::SagaCompletionRequiresResumableFinality { operation } => write!(
                f,
                "saga completion lifecycle operation {} requires resumable finality",
                operation.name()
            ),
            Self::SlotRelationWithoutAuthorizationSlot => f.write_str(
                "lifecycle stage plan cannot declare a slot relation without a required authorization slot",
            ),
            Self::AuthorizationScopeDisagreesWithStagePlan => f.write_str(
                "lifecycle stage plan authorization slot disagrees with stage privilege, lock, or principal form",
            ),
            Self::EmptyDeclaredSet { field } => write!(
                f,
                "lifecycle member declaration set {} must not be empty",
                field.name()
            ),
            Self::CompensableMemberMissingSagaOperations => f.write_str(
                "compensable lifecycle member declaration must admit finalize_service and compensate_service",
            ),
            Self::PrimaryFinalityNotAdmitted { finality_mode } => write!(
                f,
                "primary finality mode {} is absent from accepted_finality_modes",
                finality_mode.name()
            ),
            Self::NonMutatingCrashRepetitionOperation { operation } => write!(
                f,
                "non-mutating lifecycle operation {} cannot appear in crash_repeating_operations",
                operation.name()
            ),
            Self::UnadmittedCrashRepetitionOperation { operation } => write!(
                f,
                "crash-repeating lifecycle operation {} is absent from accepted_operations",
                operation.name()
            ),
            Self::InconsistentDeclaredFormSets => f.write_str(
                "lifecycle member declaration form sets disagree with declared host platform, scopes, codecs, operations, or finality modes",
            ),
        }
    }
}

impl Error for LifecycleDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::EmptyProductEncoding
            | Self::EncodedFrameExceedsMaximum { .. }
            | Self::UnsupportedEncodingVersion { .. }
            | Self::InvalidEncodedFrameLength { .. }
            | Self::NonCanonicalBooleanByte { .. }
            | Self::NonCanonicalUnitNamePadding
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::InvalidUnitName { .. }
            | Self::LeaseTtlOutOfBounds { .. }
            | Self::OperationDeadlineOutOfBounds { .. }
            | Self::ZeroConfirmationNonce
            | Self::ZeroTimestamp
            | Self::CommandFormMismatch { .. }
            | Self::AuthorizationFormMismatch { .. }
            | Self::OutcomeFormMismatch { .. }
            | Self::UnsupportedBinaryMerkleRootForm { .. }
            | Self::InstalledServiceMissingBinaryCommitment { .. }
            | Self::NotInstalledServiceCarriesBinaryCommitment
            | Self::UnexpectedOutcomeSlotCustodyMode { .. }
            | Self::AuthorizationCommandRelationMismatch
            | Self::ResumableFinalityForbidsPostEffectRefusal
            | Self::InconsistentPostAdmissionRefusalDeclaration
            | Self::InspectionOperationForbidsFinalityMode { .. }
            | Self::InspectionOperationForbidsAuthorizationSlot { .. }
            | Self::MutatingOperationRequiresFinalityMode { .. }
            | Self::SagaCompletionRequiresResumableFinality { .. }
            | Self::SlotRelationWithoutAuthorizationSlot
            | Self::AuthorizationScopeDisagreesWithStagePlan
            | Self::EmptyDeclaredSet { .. }
            | Self::CompensableMemberMissingSagaOperations
            | Self::PrimaryFinalityNotAdmitted { .. }
            | Self::NonMutatingCrashRepetitionOperation { .. }
            | Self::UnadmittedCrashRepetitionOperation { .. }
            | Self::InconsistentDeclaredFormSets => None,
        }
    }
}
