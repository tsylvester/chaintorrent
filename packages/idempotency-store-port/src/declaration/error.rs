//! Secret-free `Display`, `std::error::Error`, and `From<IdempotencyPrimitiveError>` implementations for [`IdempotencyStoreDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;

use super::interface::IdempotencyStoreDeclarationError;

impl From<IdempotencyPrimitiveError> for IdempotencyStoreDeclarationError {
    fn from(value: IdempotencyPrimitiveError) -> Self {
        Self::IdempotencyPrimitive(value)
    }
}

impl Display for IdempotencyStoreDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "idempotency primitive refusal: {inner}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code: {wire_code}", domain.name())
            }
            Self::NamespaceLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "namespace byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::InvalidNamespaceSyntax => write!(
                f,
                "namespace violates canonical lowercase ASCII [a-z0-9_.-], edge, or '..' rules"
            ),
            Self::LeaseBoundsInvalid {
                min_millis,
                max_millis,
            } => write!(
                f,
                "invalid lease duration bounds {min_millis}..={max_millis} ms"
            ),
            Self::RetentionBoundsInvalid {
                min_millis,
                max_millis,
            } => write!(f, "invalid retention bounds {min_millis}..={max_millis} ms"),
            Self::LeaseDurationOutOfBounds {
                min_millis,
                max_millis,
                actual_millis,
            } => write!(
                f,
                "lease duration {actual_millis} ms outside {min_millis}..={max_millis} ms"
            ),
            Self::RetentionDurationOutOfBounds {
                min_millis,
                max_millis,
                actual_millis,
            } => write!(
                f,
                "retention duration {actual_millis} ms outside {min_millis}..={max_millis} ms"
            ),
            Self::RetentionShorterThanLease {
                lease_duration_millis,
                retention_duration_millis,
            } => write!(
                f,
                "retention duration {retention_duration_millis} ms is shorter than lease {lease_duration_millis} ms"
            ),
            Self::ZeroGrantOrSettlementTimestamp => {
                write!(f, "grant or settlement timestamp must be non-zero")
            }
            Self::TimestampDeadlineOverflow {
                base_unix_millis,
                duration_millis,
            } => write!(
                f,
                "timestamp deadline overflow adding {duration_millis} ms to {base_unix_millis}"
            ),
            Self::LeaseExpiryNotAfterKeyIssue {
                issued_at_unix_millis,
                lease_expires_at_unix_millis,
            } => write!(
                f,
                "lease expiry {lease_expires_at_unix_millis} ms must exceed key issue {issued_at_unix_millis} ms"
            ),
            Self::LeaseStillLiveAtObservation {
                lease_expires_at_unix_millis,
                observed_at_unix_millis,
            } => write!(
                f,
                "lease observed at {observed_at_unix_millis} ms remains live until {lease_expires_at_unix_millis} ms"
            ),
            Self::FencingTokenMatchesActiveGrant { active_grant } => write!(
                f,
                "fencing token {} matches active grant and is not non-current",
                active_grant.sequence()
            ),
            Self::PublicFingerprintByteCeilingOutOfBounds {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "public fingerprint byte ceiling {actual_bytes} outside 1..={max_bytes}"
            ),
            Self::ZeroSlotKeyedDigest => write!(f, "slot keyed digest must not be all zeros"),
            Self::EmptyFingerprintSlotList => {
                write!(f, "input fingerprint record requires at least one slot")
            }
            Self::FingerprintSlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "fingerprint slot count {actual_count} outside 1..={max_count}"
            ),
            Self::NonAscendingSlotIndex {
                previous_slot_index,
                offending_slot_index,
            } => write!(
                f,
                "non-ascending slot index {offending_slot_index} after {previous_slot_index}"
            ),
            Self::IdenticalKeyPayloadNotMismatched => write!(
                f,
                "stage-payload mismatch witness requires divergent input fingerprint or deduplication identity"
            ),
            Self::MemoryOnlyCustodyForbidden { material_kind } => write!(
                f,
                "memory-only secret material kind {} cannot enter durable store custody",
                material_kind.name()
            ),
            Self::SingleUseByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "single-use or secret byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::CustodySlotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "custody slot form mismatch: expected {expected_form:?}, got {actual_form:?}"
            ),
            Self::SecretCustodyRequiresAtRestCiphertext => write!(
                f,
                "secret-bearing custody slot requires authenticated at-rest ciphertext"
            ),
            Self::PublicCustodyRejectsCiphertextEnvelope => {
                write!(f, "public custody slot rejects at-rest ciphertext envelope")
            }
            Self::EncryptedCiphertextLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "encrypted custody ciphertext length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::Caip2PrincipalFormMismatch {
                namespace,
                principal_form,
            } => write!(
                f,
                "CAIP-2 namespace {} disagrees with principal form {}",
                namespace.name(),
                principal_form.name()
            ),
            Self::ZeroVerifierKeyIdentifier => {
                write!(f, "claim-voucher verifier_key_id must not be all zeros")
            }
            Self::NonAuthoritativeRotationScheme { signer_scheme } => write!(
                f,
                "signature scheme {} lacks post-quantum rotation authority",
                signer_scheme.name()
            ),
            Self::InvalidReplayKeyingMode {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "replay-keying mode {} does not match expected {}",
                actual_mode.name(),
                expected_mode.name()
            ),
            Self::ZeroRotationCounter => write!(f, "key-rotation counter must be non-zero"),
            Self::InvalidHostDeduplicationLabel => write!(
                f,
                "host deduplication label violates length, trimming, or printable ASCII rules"
            ),
            Self::SingleUseOutputRequiresCustodyForm => {
                write!(
                    f,
                    "single-use output slot requires a SingleUseCustodySlotForm"
                )
            }
            Self::MultiUseOutputRejectsSingleUseCustodyForm => write!(
                f,
                "multi-use output slot cannot carry a SingleUseCustodySlotForm"
            ),
            Self::OutputEncryptionModeMismatch => write!(
                f,
                "output slot custody encryption mode disagrees with SingleUseCustodySlotForm"
            ),
            Self::EmptyOutcomeOutputSlots => {
                write!(
                    f,
                    "OutputProducts outcome form requires at least one output slot"
                )
            }
            Self::OutcomeOutputSlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "output or custody slot count {actual_count} outside 1..={max_count}"
            ),
            Self::ScopeNotAdmittedByTable {
                table_kind,
                scope_kind,
            } => write!(
                f,
                "scope {} is not admitted by table {}",
                scope_kind.name(),
                table_kind.name()
            ),
            Self::SettlementPrecedesKeyIssue {
                issued_at_unix_millis,
                settled_at_unix_millis,
            } => write!(
                f,
                "settlement timestamp {settled_at_unix_millis} precedes key issue {issued_at_unix_millis}"
            ),
            Self::OutcomeSlotDeclarationMismatch => write!(
                f,
                "outcome record output_slot_declarations diverge from envelope payload"
            ),
            Self::SagaStageCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "compensable saga stage count {actual_count} outside 1..={max_count}"
            ),
            Self::SagaCorrelationMismatch => {
                write!(f, "saga stage or child key correlation_id mismatch")
            }
            Self::MissingSagaTransitionChildKey => write!(
                f,
                "saga stage compensation or finalizer state requires derived child key"
            ),
            Self::UnresolvableSagaRequiresEscalation => write!(
                f,
                "unresolvable saga run or stage requires non-Clear escalation state"
            ),
            Self::EmptyAdmittedSet => {
                write!(f, "capability BTreeSet must contain at least one element")
            }
            Self::OperationTableNotAdmitted {
                operation_kind,
                required_table,
            } => write!(
                f,
                "operation {} requires table {} to be admitted",
                operation_kind.name(),
                required_table.name()
            ),
            Self::ScanBatchExceedsMaximum {
                actual_records,
                max_records,
            } => write!(
                f,
                "scan batch ceiling {actual_records} outside 1..={max_records}"
            ),
            Self::AtRestSecretEncryptionMandatory => write!(
                f,
                "durable idempotency store member declaration must enforce at-rest secret encryption"
            ),
        }
    }
}

impl Error for IdempotencyStoreDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::NamespaceLengthOutOfBounds { .. }
            | Self::InvalidNamespaceSyntax
            | Self::LeaseBoundsInvalid { .. }
            | Self::RetentionBoundsInvalid { .. }
            | Self::LeaseDurationOutOfBounds { .. }
            | Self::RetentionDurationOutOfBounds { .. }
            | Self::RetentionShorterThanLease { .. }
            | Self::ZeroGrantOrSettlementTimestamp
            | Self::TimestampDeadlineOverflow { .. }
            | Self::LeaseExpiryNotAfterKeyIssue { .. }
            | Self::LeaseStillLiveAtObservation { .. }
            | Self::FencingTokenMatchesActiveGrant { .. }
            | Self::PublicFingerprintByteCeilingOutOfBounds { .. }
            | Self::ZeroSlotKeyedDigest
            | Self::EmptyFingerprintSlotList
            | Self::FingerprintSlotCountExceedsMaximum { .. }
            | Self::NonAscendingSlotIndex { .. }
            | Self::IdenticalKeyPayloadNotMismatched
            | Self::MemoryOnlyCustodyForbidden { .. }
            | Self::SingleUseByteLengthOutOfBounds { .. }
            | Self::CustodySlotFormMismatch { .. }
            | Self::SecretCustodyRequiresAtRestCiphertext
            | Self::PublicCustodyRejectsCiphertextEnvelope
            | Self::EncryptedCiphertextLengthOutOfBounds { .. }
            | Self::Caip2PrincipalFormMismatch { .. }
            | Self::ZeroVerifierKeyIdentifier
            | Self::NonAuthoritativeRotationScheme { .. }
            | Self::InvalidReplayKeyingMode { .. }
            | Self::ZeroRotationCounter
            | Self::InvalidHostDeduplicationLabel
            | Self::SingleUseOutputRequiresCustodyForm
            | Self::MultiUseOutputRejectsSingleUseCustodyForm
            | Self::OutputEncryptionModeMismatch
            | Self::EmptyOutcomeOutputSlots
            | Self::OutcomeOutputSlotCountExceedsMaximum { .. }
            | Self::ScopeNotAdmittedByTable { .. }
            | Self::SettlementPrecedesKeyIssue { .. }
            | Self::OutcomeSlotDeclarationMismatch
            | Self::SagaStageCountExceedsMaximum { .. }
            | Self::SagaCorrelationMismatch
            | Self::MissingSagaTransitionChildKey
            | Self::UnresolvableSagaRequiresEscalation
            | Self::EmptyAdmittedSet
            | Self::OperationTableNotAdmitted { .. }
            | Self::ScanBatchExceedsMaximum { .. }
            | Self::AtRestSecretEncryptionMandatory => None,
        }
    }
}
