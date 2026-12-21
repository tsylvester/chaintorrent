//! Error `Display`/`Error::source` implementations and secret-free `Debug` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::identifiers_and_errors::lock_state;
use super::interface_contract::{
    LifecyclePortContractDeps, LifecycleSubstituteSubjectFactory,
    LifecycleSubstituteSubjectFactoryConstructorParams, PreparedLifecyclePortContractSubject,
};
use super::interface_errors::{
    LifecyclePortContractError, LifecycleSubstituteControlError, LifecycleSubstituteMemberError,
    LifecycleSubstituteSetupError,
};
use super::interface_substitute::{
    LifecyclePortSubstitute, LifecyclePortSubstituteConstructorParams,
    LifecycleSubstituteFromFactoryParams,
};

impl Display for LifecycleSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroInitialTimestamp => f.write_str("initial virtual-clock timestamp is zero"),
            Self::ZeroInstanceIdentifier => f.write_str("substitute instance identifier is zero"),
            Self::UnregisteredBackingStoreMember { identifier } => write!(
                f,
                "backing idempotency store member {} is unregistered or miskeyed",
                identifier.name()
            ),
            Self::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "fingerprint digest key length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::DigestContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "fingerprint digest context length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::DeadlineCeilingOutOfBounds {
                configured_deadline_millis,
            } => write!(
                f,
                "configured lifecycle deadline ceiling {configured_deadline_millis} ms is out of bounds"
            ),
            Self::StoreComposition(refusal) => {
                write!(
                    f,
                    "backing idempotency store composition refused: {refusal}"
                )
            }
        }
    }
}

impl Error for LifecycleSubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StoreComposition(refusal) => Some(refusal),
            Self::ZeroInitialTimestamp
            | Self::ZeroInstanceIdentifier
            | Self::UnregisteredBackingStoreMember { .. }
            | Self::FingerprintDigestKeyExceedsMaximum { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DeadlineCeilingOutOfBounds { .. } => None,
        }
    }
}

impl Display for LifecycleSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "virtual clock overflow advancing {current_unix_millis} ms by {delta_millis} ms"
            ),
            Self::InstanceSequenceExhausted { last_instance_id } => write!(
                f,
                "peer instance sequence exhausted after instance {last_instance_id}"
            ),
            Self::PrincipalFormDisagreesWithUnitKey {
                expected_form,
                actual_form,
            } => write!(
                f,
                "seeded owner principal form {} disagrees with unit key form {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::ZeroSeedTimestamp => f.write_str("seeded host entry timestamp is zero"),
            Self::InstalledSeedMissingBinaryRoot { registration_state } => write!(
                f,
                "seeded service entry in state {} is missing active binary root",
                registration_state.name()
            ),
            Self::UninstalledSeedCarriesBinaryRoot => f.write_str(
                "seeded not_installed service entry must not carry an active binary root",
            ),
            Self::InvalidSeedLockExpiry {
                acquired_at_unix_millis,
                lease_expires_at_unix_millis,
            } => write!(
                f,
                "seeded lock lease expiry {lease_expires_at_unix_millis} must exceed acquisition {acquired_at_unix_millis}"
            ),
        }
    }
}

impl Error for LifecycleSubstituteControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for LifecycleSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SupervisorUnavailable { operation } => write!(
                f,
                "simulated OS supervisor unavailable for operation {}",
                operation.name()
            ),
            Self::OperationDeadlineExceeded {
                operation,
                effective_deadline_millis,
            } => write!(
                f,
                "simulated OS supervisor deadline {effective_deadline_millis} ms exceeded for operation {}",
                operation.name()
            ),
            Self::PrivilegeElevationRefused {
                operation,
                privilege_scope,
            } => write!(
                f,
                "simulated OS privilege scope {} refused for operation {}",
                privilege_scope.name(),
                operation.name()
            ),
            Self::ExecutionScopeRejected {
                operation,
                actual_scope,
            } => write!(
                f,
                "execution scope {} rejected for operation {}",
                actual_scope.name(),
                operation.name()
            ),
            Self::InspectionForbidsResumeByKey { operation } => write!(
                f,
                "read-only inspection operation {} forbids resume_by_key",
                operation.name()
            ),
            Self::ProductReceipt { slot, source } => write!(
                f,
                "lifecycle {} product receipt decoding failed: {source}",
                slot.name()
            ),
            Self::MissingStagedCommandForResume { operation } => write!(
                f,
                "missing staged command for resume_by_key on operation {}",
                operation.name()
            ),
            Self::IdempotencyStore(source) => {
                write!(f, "backing idempotency store error: {source}")
            }
            Self::SingleInstanceLockContention {
                unit_name,
                lock_scope,
            } => write!(
                f,
                "single-instance lock {} under scope {} held by another instance",
                unit_name.as_str(),
                lock_scope.name()
            ),
            Self::ServiceUnitNotInstalled {
                operation,
                unit_name,
            } => write!(
                f,
                "daemon service unit {} is not installed for operation {}",
                unit_name.as_str(),
                operation.name()
            ),
            Self::ExistingCommittedServiceConflict {
                unit_name,
                registration_state,
            } => write!(
                f,
                "existing committed daemon service unit {} in state {} conflicts with compensable install",
                unit_name.as_str(),
                registration_state.name()
            ),
            Self::SupersededCommandFencingToken {
                unit_name,
                presented_token,
                observed_token,
            } => write!(
                f,
                "command fencing token {} superseded by observed token {} on unit {}",
                presented_token.sequence(),
                observed_token.sequence(),
                unit_name.as_str()
            ),
            Self::ServiceUnitUnresolvableRuntimeState {
                operation,
                unit_name,
                runtime_state,
            } => write!(
                f,
                "daemon service unit {} in runtime state {} blocks operation {}",
                unit_name.as_str(),
                runtime_state.name(),
                operation.name()
            ),
            Self::InFlightInterruptedBeforeEffect { operation } => write!(
                f,
                "simulated crash after custody grant and before host effect on operation {}",
                operation.name()
            ),
            Self::InFlightInterruptedBeforeSettle { operation } => write!(
                f,
                "simulated crash after host effect and before durable settlement on operation {}",
                operation.name()
            ),
            Self::PostSettlementVerificationFailed { operation } => write!(
                f,
                "simulated post-settlement verification failed on operation {}",
                operation.name()
            ),
            Self::DeadlineArithmeticOverflow {
                current_unix_millis,
                duration_millis,
            } => write!(
                f,
                "deadline arithmetic overflow adding {duration_millis} ms to {current_unix_millis} ms"
            ),
        }
    }
}

impl Error for LifecycleSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProductReceipt { source, .. } => Some(source),
            Self::IdempotencyStore(source) => Some(source.as_ref()),
            Self::SupervisorUnavailable { .. }
            | Self::OperationDeadlineExceeded { .. }
            | Self::PrivilegeElevationRefused { .. }
            | Self::ExecutionScopeRejected { .. }
            | Self::InspectionForbidsResumeByKey { .. }
            | Self::MissingStagedCommandForResume { .. }
            | Self::SingleInstanceLockContention { .. }
            | Self::ServiceUnitNotInstalled { .. }
            | Self::ExistingCommittedServiceConflict { .. }
            | Self::SupersededCommandFencingToken { .. }
            | Self::ServiceUnitUnresolvableRuntimeState { .. }
            | Self::InFlightInterruptedBeforeEffect { .. }
            | Self::InFlightInterruptedBeforeSettle { .. }
            | Self::PostSettlementVerificationFailed { .. }
            | Self::DeadlineArithmeticOverflow { .. } => None,
        }
    }
}

impl Display for LifecyclePortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CasesPerFormOutOfBounds {
                cases_per_form,
                max_cases_per_form,
            } => write!(
                f,
                "port contract cases_per_form {cases_per_form} outside 1..={max_cases_per_form}"
            ),
            Self::ZeroInitialTimestampConfigured => {
                f.write_str("port contract initial_unix_millis must be nonzero")
            }
            Self::FaultInjectorRequired => f.write_str(
                "port contract requires fault_injector when require_fault_injection is true",
            ),
            Self::SubjectPreparation { check, source } => write!(
                f,
                "port contract subject preparation failed during {}: {source}",
                check.name()
            ),
            Self::SubjectControl { check, source } => write!(
                f,
                "port contract subject control failed during {}: {source}",
                check.name()
            ),
            Self::BaselineCallContract { check, source } => write!(
                f,
                "port contract baseline conformance failed during {}: {source}",
                check.name()
            ),
            Self::LifecycleInvocation {
                check,
                operation,
                source,
            } => write!(
                f,
                "port contract unexpected invocation error during {} ({}): {source}",
                check.name(),
                operation.name()
            ),
            Self::ExpectedRefusalMissing { check, operation } => write!(
                f,
                "port contract expected refusal missing during {} ({})",
                check.name(),
                operation.name()
            ),
            Self::DispositionOrRefusalMismatch {
                check,
                operation,
                expected_disposition,
                actual_disposition,
                expected_refusal,
                actual_refusal,
            } => write!(
                f,
                "port contract refusal mismatch during {} ({}): expected ({}, {:?}), got ({}, {:?})",
                check.name(),
                operation.name(),
                expected_disposition.name(),
                expected_refusal.map(crate::error::LifecycleRefusalKind::name),
                actual_disposition.name(),
                actual_refusal.map(crate::error::LifecycleRefusalKind::name)
            ),
            Self::SingleUseRecoveryMismatch {
                check,
                operation,
                expected_present,
                actual_present,
            } => write!(
                f,
                "port contract single-use recovery mismatch during {} ({}): expected_present={expected_present}, actual_present={actual_present}",
                check.name(),
                operation.name()
            ),
            Self::OutcomeOrStateMismatch { check, operation } => write!(
                f,
                "port contract outcome or state mismatch during {} ({})",
                check.name(),
                operation.name()
            ),
            Self::Reconciliation { check, source } => write!(
                f,
                "port contract reconciliation failed during {}: {source}",
                check.name()
            ),
            Self::ReconciliationResolutionMismatch {
                check,
                expected_resolution,
                actual_resolution,
            } => write!(
                f,
                "port contract reconciliation resolution mismatch during {}: expected {}, got {}",
                check.name(),
                expected_resolution.name(),
                actual_resolution.name()
            ),
            Self::CaseCountOverflow => f.write_str("port contract verified counter overflowed"),
        }
    }
}

impl Error for LifecyclePortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SubjectPreparation { source, .. }
            | Self::SubjectControl { source, .. }
            | Self::LifecycleInvocation { source, .. } => Some(source.as_ref()),
            Self::BaselineCallContract { source, .. } => Some(source.as_ref()),
            Self::Reconciliation { source, .. } => Some(source.as_ref()),
            Self::CasesPerFormOutOfBounds { .. }
            | Self::ZeroInitialTimestampConfigured
            | Self::FaultInjectorRequired
            | Self::ExpectedRefusalMissing { .. }
            | Self::DispositionOrRefusalMismatch { .. }
            | Self::SingleUseRecoveryMismatch { .. }
            | Self::OutcomeOrStateMismatch { .. }
            | Self::ReconciliationResolutionMismatch { .. }
            | Self::CaseCountOverflow => None,
        }
    }
}

impl Debug for LifecyclePortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecyclePortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field(
                "configured_deadline_millis",
                &self.configured_deadline_millis,
            )
            .field("store_member", &self.store_call_params.identifier.name())
            .field(
                "store_namespace",
                &self.store_call_params.plan_params.namespace().as_str(),
            )
            .field(
                "has_store_clock_substitute",
                &self.store_clock_substitute.is_some(),
            )
            .field("fingerprint_check", &self.fingerprint_check)
            .finish()
    }
}

impl Debug for LifecycleSubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleSubstituteFromFactoryParams")
            .field("factory", &self.factory)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for LifecyclePortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = lock_state(&self.shared_state);
        f.debug_struct("LifecyclePortSubstitute")
            .field("instance_id", &self.instance_id)
            .field("declaration", &self.declaration)
            .field(
                "configured_deadline_millis",
                &self.configured_deadline_millis,
            )
            .field(
                "store_namespace",
                &self.store_call_params.plan_params.namespace().as_str(),
            )
            .field("active_state", &guard.active_state.name())
            .field("current_unix_millis", &guard.current_unix_millis)
            .field("lock_count", &guard.locks.len())
            .field("service_count", &guard.services.len())
            .field("staged_command_count", &guard.staged_commands.len())
            .finish()
    }
}

impl Debug for PreparedLifecyclePortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedLifecyclePortContractSubject")
            .field("declaration", &self.declaration)
            .field("store_member", &self.store_call_params.identifier.name())
            .field(
                "store_namespace",
                &self.store_call_params.plan_params.namespace().as_str(),
            )
            .field("fingerprint_check", &self.fingerprint_check)
            .field("current_unix_millis", &self.current_unix_millis)
            .field("has_fault_injector", &self.fault_injector.is_some())
            .finish()
    }
}

impl Debug for LifecycleSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleSubstituteSubjectFactoryConstructorParams")
            .field("declaration", &self.declaration)
            .field("store_declaration", self.store_factory.declaration())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field(
                "configured_deadline_millis",
                &self.configured_deadline_millis,
            )
            .field("fingerprint_check", &self.fingerprint_check)
            .finish()
    }
}

impl Debug for LifecycleSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleSubstituteSubjectFactory")
            .field("declaration", &self.declaration)
            .field("store_declaration", self.store_factory.declaration())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field(
                "configured_deadline_millis",
                &self.configured_deadline_millis,
            )
            .field("fingerprint_check", &self.fingerprint_check)
            .finish()
    }
}

impl Debug for LifecyclePortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecyclePortContractDeps")
            .field(
                "subject_factory",
                &"<dyn ILifecyclePortContractSubjectFactory>",
            )
            .finish()
    }
}
