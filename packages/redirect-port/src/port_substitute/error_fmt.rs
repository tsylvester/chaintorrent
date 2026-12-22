//! `Display`, `std::error::Error`, and form-descriptor-only / metadata-only `Debug` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    PreparedRedirectPortContractSubject, RedirectPortContractRunnerDeps,
    RedirectPortContractViolation, RedirectPortSubstitute, RedirectPortSubstituteConstructorParams,
    RedirectPortSubstituteContractDriver, RedirectPortSubstituteSubjectFactory,
    RedirectPortSubstituteSubjectFactoryConstructorParams, RedirectSubstituteAdmissionError,
    RedirectSubstituteControlError, RedirectSubstituteFromFactoryParams,
    RedirectSubstituteMemberError, RedirectSubstituteSetupError,
};

impl Display for RedirectSubstituteAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized redirect substitute {} name: {unrecognized_name}",
                domain.name()
            ),
            Self::OutOfRangeTag { domain, tag } => write!(
                f,
                "out-of-range redirect substitute {} tag: {tag}",
                domain.name()
            ),
        }
    }
}

impl Error for RedirectSubstituteAdmissionError {}

impl Display for RedirectSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroInitialTimestamp => {
                f.write_str("redirect substitute initial virtual-clock timestamp must be nonzero")
            }
            Self::InvalidDigestKeyForm { actual_form } => write!(
                f,
                "redirect substitute digest key requires 32-byte DerivedKeyMaterial form, observed {actual_form:?}"
            ),
            Self::AllZeroDigestKeyMaterial => {
                f.write_str("redirect substitute digest key material must not be all-zero")
            }
            Self::StoreSetup(source) => {
                write!(f, "backing idempotency store setup failed: {source}")
            }
            Self::UnregisteredStoreMember { store_member } => write!(
                f,
                "idempotency store member '{}' is not registered in idempotency_store.members",
                store_member.name()
            ),
        }
    }
}

impl Error for RedirectSubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StoreSetup(source) => Some(source),
            Self::ZeroInitialTimestamp
            | Self::InvalidDigestKeyForm { .. }
            | Self::AllZeroDigestKeyMaterial
            | Self::UnregisteredStoreMember { .. } => None,
        }
    }
}

impl Display for RedirectSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "redirect substitute virtual clock overflow adding {delta_millis}ms to {current_unix_millis}ms"
            ),
            Self::StoreClockControl(source) => {
                write!(
                    f,
                    "attached idempotency store virtual clock control failed: {source}"
                )
            }
            Self::HostConfigReceipt(source) => {
                write!(
                    f,
                    "simulated host configuration receipt check failed: {source}"
                )
            }
            Self::TargetScopeMismatch {
                target_scope,
                binding_scope,
            } => write!(
                f,
                "target redirect scope '{}' disagreed with scoped binding form scope '{}'",
                target_scope.name(),
                binding_scope.name()
            ),
        }
    }
}

impl Error for RedirectSubstituteControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StoreClockControl(source) => Some(source),
            Self::HostConfigReceipt(source) => Some(source.as_ref()),
            Self::VirtualClockOverflow { .. } | Self::TargetScopeMismatch { .. } => None,
        }
    }
}

impl Display for RedirectSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostConfigUnavailable { operation, scope } => write!(
                f,
                "simulated host configuration unavailable for {} in scope {}",
                operation.name(),
                scope.name()
            ),
            Self::ConfigPermissionDenied { operation, scope } => write!(
                f,
                "simulated host configuration permission denied for {} in scope {}",
                operation.name(),
                scope.name()
            ),
            Self::ExternalConfigDriftDetected {
                operation,
                scope,
                backup_policy,
            } => write!(
                f,
                "external host configuration drift refused {} in scope {} under policy {}",
                operation.name(),
                scope.name(),
                backup_policy.name()
            ),
            Self::MutationInterruptedBeforeWrite { operation, scope } => write!(
                f,
                "simulated crash before host write during {} in scope {}",
                operation.name(),
                scope.name()
            ),
            Self::MutationSettledBeforeStoreCommit { operation, scope } => write!(
                f,
                "simulated crash after host mutation before store commit during {} in scope {}",
                operation.name(),
                scope.name()
            ),
            Self::ExternalDriftDuringInFlightWrite { operation, scope } => write!(
                f,
                "simulated external drift during in-flight {} write in scope {}",
                operation.name(),
                scope.name()
            ),
            Self::PostSettlementResponseDropped { operation, scope } => write!(
                f,
                "simulated post-settlement notification drop after {} in scope {}",
                operation.name(),
                scope.name()
            ),
            Self::UnrecordedResumeKey { operation } => write!(
                f,
                "unfenced ResumeByKey for {} targeted an unrecorded execution key",
                operation.name()
            ),
            Self::UnknownReclaimedExecutionContext {
                operation,
                fencing_token,
            } => write!(
                f,
                "missing or misaligned reclaimed execution context for {} under fencing token {}",
                operation.name(),
                fencing_token.sequence()
            ),
            Self::SupersededReclaimedLeaseToken {
                presented_token,
                active_token,
            } => write!(
                f,
                "reclaimed lease fencing token {} was superseded by active token {}",
                presented_token.sequence(),
                active_token.sequence()
            ),
            Self::StoreOperationFailed(source) => {
                write!(f, "backing idempotency store operation failed: {source}")
            }
            Self::SettledRecordDecodeFailed(source) => {
                write!(f, "settled redirect outcome record decode failed: {source}")
            }
            Self::OutcomeRecordAssemblyFailed(source) => {
                write!(
                    f,
                    "redirect durable outcome record assembly failed: {source}"
                )
            }
            Self::UnexpectedStoreResponseArm {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "idempotency store returned unexpected response arm '{}' for '{}'",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::SimulatedOutputAssemblyFailed(source) => {
                write!(f, "simulated redirect output assembly failed: {source}")
            }
        }
    }
}

impl Error for RedirectSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StoreOperationFailed(source) => Some(source.as_ref()),
            Self::SettledRecordDecodeFailed(source) => Some(source.as_ref()),
            Self::OutcomeRecordAssemblyFailed(source) => Some(source.as_ref()),
            Self::SimulatedOutputAssemblyFailed(source) => Some(source.as_ref()),
            Self::HostConfigUnavailable { .. }
            | Self::ConfigPermissionDenied { .. }
            | Self::ExternalConfigDriftDetected { .. }
            | Self::MutationInterruptedBeforeWrite { .. }
            | Self::MutationSettledBeforeStoreCommit { .. }
            | Self::ExternalDriftDuringInFlightWrite { .. }
            | Self::PostSettlementResponseDropped { .. }
            | Self::UnrecordedResumeKey { .. }
            | Self::UnknownReclaimedExecutionContext { .. }
            | Self::SupersededReclaimedLeaseToken { .. }
            | Self::UnexpectedStoreResponseArm { .. } => None,
        }
    }
}

impl Display for RedirectPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroSamplesConfigured => {
                f.write_str("redirect port-contract runner requires sample_count >= 1")
            }
            Self::ZeroInitialTimestampConfigured => {
                f.write_str("redirect port-contract runner requires initial_unix_millis >= 1")
            }
            Self::BaselineCallContract(source) => {
                write!(f, "baseline redirect call contract check failed: {source}")
            }
            Self::SubjectPreparation { check, source } => write!(
                f,
                "port-contract check '{}' subject preparation failed: {source}",
                check.name()
            ),
            Self::DriverControl { check, source } => write!(
                f,
                "port-contract check '{}' driver control failed: {source}",
                check.name()
            ),
            Self::UnexpectedPortError {
                check,
                operation,
                source,
            } => write!(
                f,
                "port-contract check '{}' operation '{}' returned unexpected port error: {source}",
                check.name(),
                operation.name()
            ),
            Self::UnexpectedReconcileError {
                check,
                operation,
                source,
            } => write!(
                f,
                "port-contract check '{}' operation '{}' returned unexpected reconcile error: {source}",
                check.name(),
                operation.name()
            ),
            Self::OutputReceiptFailure {
                check,
                operation,
                source,
            } => write!(
                f,
                "port-contract check '{}' operation '{}' output failed receipt verification: {source}",
                check.name(),
                operation.name()
            ),
            Self::ExpectedRefusalMissing {
                check,
                operation,
                expected_disposition,
            } => write!(
                f,
                "port-contract check '{}' operation '{}' unexpectedly succeeded instead of refusing with {}",
                check.name(),
                operation.name(),
                expected_disposition.name()
            ),
            Self::RefusalDispositionMismatch {
                check,
                operation,
                expected_disposition,
                actual_disposition,
                actual_refusal,
            } => write!(
                f,
                "port-contract check '{}' operation '{}' expected disposition '{}' but observed '{}' (refusal={:?})",
                check.name(),
                operation.name(),
                expected_disposition.name(),
                actual_disposition.name(),
                actual_refusal.map(|r| r.name())
            ),
            Self::SingleUseRecoveryMismatch {
                check,
                operation,
                expected_recovered,
                actual_recovered,
            } => write!(
                f,
                "port-contract check '{}' operation '{}' expected single-use recovery={} but observed {}",
                check.name(),
                operation.name(),
                expected_recovered,
                actual_recovered
            ),
            Self::StateInvariantViolation {
                check,
                operation,
                detail,
            } => write!(
                f,
                "port-contract check '{}' operation '{}' violated invariant: {detail}",
                check.name(),
                operation.name()
            ),
        }
    }
}

impl Error for RedirectPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BaselineCallContract(source) => Some(source.as_ref()),
            Self::SubjectPreparation { source, .. }
            | Self::DriverControl { source, .. }
            | Self::UnexpectedPortError { source, .. } => Some(source.as_ref()),
            Self::UnexpectedReconcileError { source, .. } => Some(source.as_ref()),
            Self::OutputReceiptFailure { source, .. } => Some(source.as_ref()),
            Self::ZeroSamplesConfigured
            | Self::ZeroInitialTimestampConfigured
            | Self::ExpectedRefusalMissing { .. }
            | Self::RefusalDispositionMismatch { .. }
            | Self::SingleUseRecoveryMismatch { .. }
            | Self::StateInvariantViolation { .. } => None,
        }
    }
}

impl Debug for RedirectPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortSubstituteConstructorParams")
            .field("member", &self.declaration.identifier().name())
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .field("store_member", &self.store_member.name())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field(
                "has_backing_store_substitute",
                &self.backing_store_substitute.is_some(),
            )
            .finish()
    }
}

impl Debug for RedirectSubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectSubstituteFromFactoryParams")
            .field("member", &self.factory.declaration.identifier().name())
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for RedirectPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = lock_state(&self.shared_state);
        f.debug_struct("RedirectPortSubstitute")
            .field("member", &self.declaration.identifier().name())
            .field("active_state", &guard.active_state.name())
            .field("current_unix_millis", &guard.current_unix_millis)
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .field("store_member", &self.store_member.name())
            .field("host_config_count", &guard.host_configs.len())
            .field("recorded_execution_count", &guard.host_executions.len())
            .field(
                "reclaimed_context_count",
                &guard.pending_reclaimed_contexts.len(),
            )
            .finish()
    }
}

impl Debug for RedirectPortSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortSubstituteSubjectFactoryConstructorParams")
            .field("member", &self.declaration.identifier().name())
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .field("store_member", &self.store_declaration.identifier().name())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field(
                "store_wrapping_key_form",
                &self.store_wrapping_key.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for RedirectPortSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortSubstituteSubjectFactory")
            .field("member", &self.declaration.identifier().name())
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .field(
                "store_member",
                &self.store_factory.declaration().identifier().name(),
            )
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .finish()
    }
}

impl Debug for RedirectPortSubstituteContractDriver {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortSubstituteContractDriver")
            .field("redirect_substitute", &self.redirect_substitute)
            .field(
                "store_member",
                &self.redirect_substitute.store_member.name(),
            )
            .finish()
    }
}

impl Debug for PreparedRedirectPortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedRedirectPortContractSubject")
            .field("member", &self.declaration.identifier().name())
            .field("store_member", &self.store_member.name())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("current_unix_millis", &self.current_unix_millis)
            .finish()
    }
}

impl Debug for RedirectPortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortContractRunnerDeps")
            .field(
                "subject_factory",
                &"<dyn IRedirectPortContractSubjectFactory>",
            )
            .finish()
    }
}
