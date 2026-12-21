//! `Display` and `std::error::Error` implementations for [`CredentialStoreSubstituteMemberError`] and [`CredentialStorePortContractError`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{CredentialStorePortContractError, CredentialStoreSubstituteMemberError};
use super::interface_contract::ErasedErrorSourceRef;

impl Display for CredentialStoreSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeychainLocked { operation_kind } => {
                write!(
                    f,
                    "credential_store_substitute: keychain locked during {}",
                    operation_kind.name()
                )
            }
            Self::BackendUnavailable { operation_kind } => {
                write!(
                    f,
                    "credential_store_substitute: backend unavailable during {}",
                    operation_kind.name()
                )
            }
            Self::AccessControlRefused { operation_kind } => {
                write!(
                    f,
                    "credential_store_substitute: access control refused during {}",
                    operation_kind.name()
                )
            }
            Self::InFlightMutationInterrupted { operation_kind } => {
                write!(
                    f,
                    "credential_store_substitute: in-flight mutation interrupted during {}",
                    operation_kind.name()
                )
            }
            Self::PostCommitResponseDropped { operation_kind } => {
                write!(
                    f,
                    "credential_store_substitute: post-commit response dropped during {}",
                    operation_kind.name()
                )
            }
            Self::CompositionAcceptance(source) => {
                write!(
                    f,
                    "credential_store_substitute: composition acceptance refused ({source})"
                )
            }
            Self::PrincipalReceiptDecode(source) => {
                write!(
                    f,
                    "credential_store_substitute: holder principal receipt decode failed ({source})"
                )
            }
            Self::HolderPrincipalValueDisagreement {
                expected_form,
                received_form,
            } => {
                write!(
                    f,
                    "credential_store_substitute: holder principal value disagreement expected_form={} received_form={}",
                    expected_form.name(),
                    received_form.name()
                )
            }
            Self::WrappingKeyCustodyInspection(source) => {
                write!(
                    f,
                    "credential_store_substitute: wrapping key custody inspection failed ({source})"
                )
            }
            Self::WrappingKeyCommit(source) => {
                write!(
                    f,
                    "credential_store_substitute: wrapping key custody commit failed ({source})"
                )
            }
            Self::LoadedSecretConstruction(source) => {
                write!(
                    f,
                    "credential_store_substitute: loaded wrapping key construction failed ({source})"
                )
            }
            Self::KeystoreCipherIntegrityFailed { slot_id } => {
                write!(
                    f,
                    "credential_store_substitute: keystore cipher integrity verification failed for slot {:02x}{:02x}",
                    slot_id.as_bytes()[0],
                    slot_id.as_bytes()[1]
                )
            }
            Self::SlotNotFound {
                operation_kind,
                slot_id,
            } => {
                write!(
                    f,
                    "credential_store_substitute: slot not found during {} (slot_prefix={:02x}{:02x})",
                    operation_kind.name(),
                    slot_id.as_bytes()[0],
                    slot_id.as_bytes()[1]
                )
            }
            Self::SlotAlreadyOccupied {
                operation_kind,
                slot_id,
                existing_state,
            } => {
                write!(
                    f,
                    "credential_store_substitute: slot already occupied in state {} during {} (slot_prefix={:02x}{:02x})",
                    existing_state.name(),
                    operation_kind.name(),
                    slot_id.as_bytes()[0],
                    slot_id.as_bytes()[1]
                )
            }
            Self::IncompatibleSlotLifecycleState {
                operation_kind,
                slot_id,
                actual_state,
            } => {
                write!(
                    f,
                    "credential_store_substitute: incompatible slot lifecycle state {} during {} (slot_prefix={:02x}{:02x})",
                    actual_state.name(),
                    operation_kind.name(),
                    slot_id.as_bytes()[0],
                    slot_id.as_bytes()[1]
                )
            }
            Self::SlotWrappingKeyWidthMismatch {
                operation_kind,
                slot_id,
                expected_width,
                actual_width,
            } => {
                write!(
                    f,
                    "credential_store_substitute: slot wrapping-key width mismatch during {} expected={} actual={} (slot_prefix={:02x}{:02x})",
                    operation_kind.name(),
                    expected_width.name(),
                    actual_width.name(),
                    slot_id.as_bytes()[0],
                    slot_id.as_bytes()[1]
                )
            }
            Self::ReplacementSlotNotActive {
                retired_slot_id,
                replacement_slot_id,
                replacement_state,
            } => {
                let state_label = replacement_state.map_or("absent", |state| state.name());
                write!(
                    f,
                    "credential_store_substitute: replacement slot not active (state={state_label}, retired_prefix={:02x}{:02x}, replacement_prefix={:02x}{:02x})",
                    retired_slot_id.as_bytes()[0],
                    retired_slot_id.as_bytes()[1],
                    replacement_slot_id.as_bytes()[0],
                    replacement_slot_id.as_bytes()[1]
                )
            }
            Self::SupersededSlotFencingToken {
                operation_kind,
                slot_id,
                presented_token,
                recorded_token,
            } => {
                write!(
                    f,
                    "credential_store_substitute: superseded fencing token during {} presented={} recorded={} (slot_prefix={:02x}{:02x})",
                    operation_kind.name(),
                    presented_token.sequence(),
                    recorded_token.sequence(),
                    slot_id.as_bytes()[0],
                    slot_id.as_bytes()[1]
                )
            }
            Self::IncompatibleRetainedOutcomeRecord {
                record_version,
                settled_fencing_token,
            } => {
                write!(
                    f,
                    "credential_store_substitute: incompatible retained outcome record version={} token={}",
                    record_version.name(),
                    settled_fencing_token.sequence()
                )
            }
            Self::UnexpectedIdempotencyStoreResponse {
                expected_operation,
                actual_operation,
            } => {
                write!(
                    f,
                    "credential_store_substitute: unexpected backing idempotency-store response expected={} actual={}",
                    expected_operation.name(),
                    actual_operation.name()
                )
            }
            Self::OutcomeRecordAssembly(source) => {
                write!(
                    f,
                    "credential_store_substitute: outcome record assembly failed ({source})"
                )
            }
            Self::IdempotencyPrimitive(source) => {
                write!(
                    f,
                    "credential_store_substitute: idempotency primitive validation failed ({source})"
                )
            }
            Self::IdempotencyStore(source) => {
                write!(
                    f,
                    "credential_store_substitute: backing idempotency store failed ({source})"
                )
            }
        }
    }
}

impl Error for CredentialStoreSubstituteMemberError {
    fn source(&self) -> Option<ErasedErrorSourceRef<'_>> {
        match self {
            Self::CompositionAcceptance(source) => Some(source.as_ref()),
            Self::PrincipalReceiptDecode(source) => Some(source.as_ref()),
            Self::WrappingKeyCustodyInspection(source) | Self::WrappingKeyCommit(source) => {
                Some(source)
            }
            Self::LoadedSecretConstruction(source) => Some(source),
            Self::OutcomeRecordAssembly(source) => Some(source.as_ref()),
            Self::IdempotencyPrimitive(source) => Some(source),
            Self::IdempotencyStore(source) => Some(source.as_ref()),
            Self::KeychainLocked { .. }
            | Self::BackendUnavailable { .. }
            | Self::AccessControlRefused { .. }
            | Self::InFlightMutationInterrupted { .. }
            | Self::PostCommitResponseDropped { .. }
            | Self::HolderPrincipalValueDisagreement { .. }
            | Self::KeystoreCipherIntegrityFailed { .. }
            | Self::SlotNotFound { .. }
            | Self::SlotAlreadyOccupied { .. }
            | Self::IncompatibleSlotLifecycleState { .. }
            | Self::SlotWrappingKeyWidthMismatch { .. }
            | Self::ReplacementSlotNotActive { .. }
            | Self::SupersededSlotFencingToken { .. }
            | Self::IncompatibleRetainedOutcomeRecord { .. }
            | Self::UnexpectedIdempotencyStoreResponse { .. } => None,
        }
    }
}

impl Display for CredentialStorePortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                sample_count_per_form,
                min_samples,
                max_samples,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: sample_count_per_form={sample_count_per_form} outside {min_samples}..={max_samples}"
                )
            }
            Self::ZeroInitialTimestamp => {
                write!(
                    f,
                    "credential_store_port_contract: zero initial virtual-clock timestamp"
                )
            }
            Self::SubjectPreparation { check, source } => {
                write!(
                    f,
                    "credential_store_port_contract: subject preparation failed in {} ({source})",
                    check.name()
                )
            }
            Self::ClockAdvancement { check, source } => {
                write!(
                    f,
                    "credential_store_port_contract: clock advancement failed in {} ({source})",
                    check.name()
                )
            }
            Self::ProducerBaseline(source) => {
                write!(
                    f,
                    "credential_store_port_contract: producer baseline failed ({source})"
                )
            }
            Self::ConsumerBaseline(source) => {
                write!(
                    f,
                    "credential_store_port_contract: consumer baseline failed ({source})"
                )
            }
            Self::UnexpectedCallFailure {
                check,
                operation_kind,
                source,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: unexpected call failure in {} during {} ({source})",
                    check.name(),
                    operation_kind.name()
                )
            }
            Self::UnexpectedReconcileFailure {
                check,
                operation_kind,
                source,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: unexpected reconcile failure in {} during {} ({source})",
                    check.name(),
                    operation_kind.name()
                )
            }
            Self::UnexpectedIdempotencyStoreFailure {
                check,
                store_operation,
                source,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: unexpected idempotency-store failure in {} during {} ({source})",
                    check.name(),
                    store_operation.name()
                )
            }
            Self::ExpectedRefusalMissing {
                check,
                operation_kind,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: expected refusal missing in {} during {}",
                    check.name(),
                    operation_kind.name()
                )
            }
            Self::ErrorDispositionMismatch {
                check,
                operation_kind,
                expected_disposition,
                actual_disposition,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: error disposition mismatch in {} during {} expected={} actual={}",
                    check.name(),
                    operation_kind.name(),
                    expected_disposition.name(),
                    actual_disposition.name()
                )
            }
            Self::UnconsumedInputRecoveryMismatch {
                check,
                operation_kind,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: unconsumed input recovery mismatch in {} during {}",
                    check.name(),
                    operation_kind.name()
                )
            }
            Self::ReconcileResolutionMismatch {
                check,
                expected_resolution,
                actual_resolution,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: reconcile resolution mismatch in {} expected={} actual={}",
                    check.name(),
                    expected_resolution.name(),
                    actual_resolution.name()
                )
            }
            Self::ReconcileRecoveryClassificationMismatch {
                check,
                expected_classification,
                actual_classification,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: reconcile recovery classification mismatch in {} expected={} actual={}",
                    check.name(),
                    expected_classification.name(),
                    actual_classification.name()
                )
            }
            Self::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind,
            } => {
                write!(
                    f,
                    "credential_store_port_contract: slot state invariant violation in {} on {} during {}",
                    check.name(),
                    identifier.name(),
                    operation_kind.name()
                )
            }
        }
    }
}

impl Error for CredentialStorePortContractError {
    fn source(&self) -> Option<ErasedErrorSourceRef<'_>> {
        match self {
            Self::SubjectPreparation { source, .. }
            | Self::ClockAdvancement { source, .. }
            | Self::UnexpectedCallFailure { source, .. } => Some(source.as_ref()),
            Self::ProducerBaseline(source) => Some(source.as_ref()),
            Self::ConsumerBaseline(source) => Some(source.as_ref()),
            Self::UnexpectedReconcileFailure { source, .. } => Some(source.as_ref()),
            Self::UnexpectedIdempotencyStoreFailure { source, .. } => Some(source.as_ref()),
            Self::SampleCountOutOfBounds { .. }
            | Self::ZeroInitialTimestamp
            | Self::ExpectedRefusalMissing { .. }
            | Self::ErrorDispositionMismatch { .. }
            | Self::UnconsumedInputRecoveryMismatch { .. }
            | Self::ReconcileResolutionMismatch { .. }
            | Self::ReconcileRecoveryClassificationMismatch { .. }
            | Self::SlotStateInvariantViolation { .. } => None,
        }
    }
}
