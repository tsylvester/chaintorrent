//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`StorageDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::StorageDeclarationError;

impl Display for StorageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "storage secret-wrapper error: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "storage single-use wrapper error: {inner}"),
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "storage idempotency primitive error: {inner}")
            }
            Self::DeploymentIdentity(inner) => {
                write!(f, "storage deployment-identity error: {inner}")
            }
            Self::MerkleCommitment(inner) => {
                write!(f, "storage merkle-commitment error: {inner}")
            }
            Self::SwarmLocators(inner) => write!(f, "storage swarm-locators error: {inner}"),
            Self::EmptyCanonicalEncoding => {
                f.write_str("storage canonical product encoding cannot be empty")
            }
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported storage product encoding-version wire code {wire_code}"
            ),
            Self::EncodedPayloadExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "storage encoded payload length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::MalformedCanonicalFrame => {
                f.write_str("malformed canonical storage product frame")
            }
            Self::NonCanonicalReencoding => {
                f.write_str("decoded storage product view did not re-encode to identical canonical bytes")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized storage {} identifier spelling {unrecognized_name:?}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized storage {} wire code {wire_code}",
                domain.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "storage digest context length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "storage digest transcript length overflowed (context={context_bytes}B, encoding={encoding_bytes}B)"
            ),
            Self::FormDescriptorMismatch => {
                f.write_str("storage product form descriptor disagreed with accepted form or view")
            }
            Self::OutputFormInheritanceMismatch => {
                f.write_str("storage response form disagreed with expected request form inheritance")
            }
            Self::FencingModeMismatch => {
                f.write_str("storage transaction fencing header disagreed with transaction form")
            }
            Self::MutationInReadOnlySnapshot => {
                f.write_str("mutating record operation is forbidden inside a read_only_snapshot transaction")
            }
            Self::EmptyTransactionOperations => {
                f.write_str("storage transaction request must contain at least one operation")
            }
            Self::TransactionOperationsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "storage transaction operation count {actual_count} exceeds maximum {max_count}"
            ),
            Self::InvalidRangeScanBounds => {
                f.write_str("storage range scan max_records or key bounds are invalid")
            }
            Self::KeyDoesNotMatchTableSchema => {
                f.write_str("storage table key does not conform to the declared table schema")
            }
            Self::RecordDoesNotMatchTableSchema => {
                f.write_str("storage table record does not conform to the declared table schema")
            }
            Self::AllZeroBytes64Value => {
                f.write_str("canonical 64-byte storage key or commitment digest cannot be all zeros")
            }
            Self::ZeroUnixMillisTimestamp => {
                f.write_str("storage Unix millisecond timestamp must be nonzero")
            }
            Self::ObjectByteLengthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "stored object byte length {actual_bytes}B lies outside 1..={max_bytes}B"
            ),
            Self::RecordPayloadLengthOutOfBounds {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "table record payload length {actual_bytes}B lies outside 1..={max_bytes}B"
            ),
            Self::CasIndexRequiresCtMerkle512 { actual_scheme_id } => write!(
                f,
                "cas_index requires ct_merkle_512_4k_v1 roots; received {}",
                actual_scheme_id.name()
            ),
            Self::InvalidCiphertextLocatorCount {
                actual_count,
                max_count,
            } => write!(
                f,
                "ciphertext_index locator count {actual_count} lies outside 1..={max_count}"
            ),
            Self::DuplicateOrMismatchedCiphertextLocator => f.write_str(
                "ciphertext_index locator duplicated another locator or disagreed with table/key metadata",
            ),
            Self::HeldSidecarsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "ciphertext_index held sidecar count {actual_count} exceeds maximum {max_count}"
            ),
            Self::DuplicateOrMismatchedSidecarBinding => f.write_str(
                "ciphertext_index sidecar binding duplicated parameter_set_digest or disagreed on scheme_id",
            ),
            Self::NonAscendingSnapshotRecordKeys => {
                f.write_str("snapshot response keys must be strictly ascending in canonical sort order")
            }
            Self::SnapshotRecordCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "snapshot response record count {actual_count} exceeds maximum {max_count}"
            ),
            Self::InvalidCommittedWriteReceipt => {
                f.write_str("committed write receipt violated operation-count, fencing, or holding-kind invariants")
            }
            Self::CheckpointFormDisallowsSingleUseTicket => {
                f.write_str("non-migration storage checkpoint form disallows single-use migration tickets")
            }
            Self::MissingRequiredMigrationTicket => {
                f.write_str("schema-migration checkpoint invocation lacked its required single-use ticket")
            }
            Self::UnexpectedMigrationTicket => {
                f.write_str("non-migration checkpoint invocation carried an unexpected single-use ticket")
            }
            Self::AllZeroPresenceNonce => {
                f.write_str("single-use migration ticket 32-byte presence nonce cannot be all zeros")
            }
            Self::InvalidCheckpointTableSchemaList => {
                f.write_str("checkpoint request table_schemas set is empty, oversized, or version-mismatched")
            }
            Self::InvalidCheckpointResponseReceipt => {
                f.write_str("checkpoint response verified_table_count lies outside 1..=17")
            }
            Self::InvalidStorageDeclaration => {
                f.write_str("storage declaration or plan parameters violated scope, retention, batch, or finality invariants")
            }
        }
    }
}

impl Error for StorageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::SwarmLocators(inner) => Some(inner),
            Self::EmptyCanonicalEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::EncodedPayloadExceedsMaximum { .. }
            | Self::MalformedCanonicalFrame
            | Self::NonCanonicalReencoding
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::FormDescriptorMismatch
            | Self::OutputFormInheritanceMismatch
            | Self::FencingModeMismatch
            | Self::MutationInReadOnlySnapshot
            | Self::EmptyTransactionOperations
            | Self::TransactionOperationsExceedMaximum { .. }
            | Self::InvalidRangeScanBounds
            | Self::KeyDoesNotMatchTableSchema
            | Self::RecordDoesNotMatchTableSchema
            | Self::AllZeroBytes64Value
            | Self::ZeroUnixMillisTimestamp
            | Self::ObjectByteLengthExceedsMaximum { .. }
            | Self::RecordPayloadLengthOutOfBounds { .. }
            | Self::CasIndexRequiresCtMerkle512 { .. }
            | Self::InvalidCiphertextLocatorCount { .. }
            | Self::DuplicateOrMismatchedCiphertextLocator
            | Self::HeldSidecarsExceedMaximum { .. }
            | Self::DuplicateOrMismatchedSidecarBinding
            | Self::NonAscendingSnapshotRecordKeys
            | Self::SnapshotRecordCountExceedsMaximum { .. }
            | Self::InvalidCommittedWriteReceipt
            | Self::CheckpointFormDisallowsSingleUseTicket
            | Self::MissingRequiredMigrationTicket
            | Self::UnexpectedMigrationTicket
            | Self::AllZeroPresenceNonce
            | Self::InvalidCheckpointTableSchemaList
            | Self::InvalidCheckpointResponseReceipt
            | Self::InvalidStorageDeclaration => None,
        }
    }
}
