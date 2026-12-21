//! Secret-free `std::fmt::Debug`, `std::fmt::Display`, and `std::error::Error::source` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    FirewallPortContractDeps, FirewallPortContractError, FirewallPortSubstitute,
    FirewallPortSubstituteConstructorParams, FirewallSubstituteControlError,
    FirewallSubstituteFromFactoryParams, FirewallSubstituteIdentifierError,
    FirewallSubstituteMemberError, FirewallSubstituteSetupError, FirewallSubstituteState,
    FirewallSubstituteSubjectFactory, FirewallSubstituteSubjectFactoryConstructorParams,
    PreparedFirewallContractSubject,
};

impl Debug for FirewallPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPortSubstituteConstructorParams")
            .field("identifier", &self.declaration.identifier().name())
            .field("store_identifier", &self.store_identifier.name())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("store_member_count", &self.idempotency_store.members.len())
            .field("fingerprint_context", &self.fingerprint_context)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish()
    }
}

impl Debug for FirewallSubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallSubstituteFromFactoryParams")
            .field("factory", &self.factory)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for FirewallPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = lock_state(&self.shared_state);
        let effective = self
            .handle_state_override
            .unwrap_or(guard.shared_active_state);
        f.debug_struct("FirewallPortSubstitute")
            .field("identifier", &self.declaration.identifier().name())
            .field("store_identifier", &self.store_identifier.name())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("fingerprint_context", &self.fingerprint_context)
            .field("shared_active_state", &guard.shared_active_state.name())
            .field(
                "handle_state_override",
                &self
                    .handle_state_override
                    .map(FirewallSubstituteState::name),
            )
            .field("effective_state", &effective.name())
            .field("current_unix_millis", &guard.current_unix_millis)
            .field("host_rule_count", &guard.host_rules.len())
            .field("staged_spec_count", &guard.staged_specs.len())
            .finish()
    }
}

impl Debug for FirewallSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallSubstituteSubjectFactoryConstructorParams")
            .field("identifier", &self.declaration.identifier().name())
            .field(
                "store_identifier",
                &self.store_declaration.identifier().name(),
            )
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("fingerprint_context", &self.fingerprint_context)
            .field(
                "store_wrapping_key_form",
                &self.store_wrapping_key.form_descriptor(),
            )
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .finish()
    }
}

impl Debug for FirewallSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallSubstituteSubjectFactory")
            .field("identifier", &self.declaration.identifier().name())
            .field(
                "store_identifier",
                &self.store_declaration.identifier().name(),
            )
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("fingerprint_context", &self.fingerprint_context)
            .field(
                "store_wrapping_key_form",
                &self.store_wrapping_key.form_descriptor(),
            )
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .finish()
    }
}

impl Debug for PreparedFirewallContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedFirewallContractSubject")
            .field("registered_member", &self.registered_member)
            .field("recovery_member", &self.recovery_member)
            .field("store_identifier", &self.store_identifier.name())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("fingerprint_context", &self.fingerprint_context)
            .field("current_unix_millis", &self.current_unix_millis)
            .finish()
    }
}

impl Debug for FirewallPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPortContractDeps")
            .field(
                "subject_factory",
                &"Arc<dyn IFirewallPortContractSubjectFactory>",
            )
            .finish()
    }
}

impl Display for FirewallSubstituteIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name {:?} for domain {}",
                unrecognized_name,
                domain.name()
            ),
        }
    }
}

impl Error for FirewallSubstituteIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnknownIdentifierName { .. } => None,
        }
    }
}

impl Display for FirewallSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroInitialTimestamp => {
                f.write_str("initial virtual-clock Unix timestamp must be >= 1 millisecond")
            }
            Self::EmptyIdempotencyStoreMembers => {
                f.write_str("idempotency-store collaborator map must not be empty")
            }
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                f,
                "idempotency-store member {} is missing or mismatched in collaborator map",
                identifier.name()
            ),
            Self::MissingRequiredStoreTable { required_table } => write!(
                f,
                "required idempotency-store table {} is not admitted",
                required_table.name()
            ),
            Self::MissingRequiredStoreOperation { required_operation } => write!(
                f,
                "required idempotency-store operation {} is not admitted",
                required_operation.name()
            ),
            Self::InvalidStoreWrappingKeyForm { actual_form } => write!(
                f,
                "store wrapping key form {:?} does not match 32-byte WrappingKey",
                actual_form
            ),
            Self::AllZeroStoreWrappingKey => {
                f.write_str("store wrapping key bytes must not be all zero")
            }
        }
    }
}

impl Error for FirewallSubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ZeroInitialTimestamp
            | Self::EmptyIdempotencyStoreMembers
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::MissingRequiredStoreTable { .. }
            | Self::MissingRequiredStoreOperation { .. }
            | Self::InvalidStoreWrappingKeyForm { .. }
            | Self::AllZeroStoreWrappingKey => None,
        }
    }
}

impl Display for FirewallSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "virtual clock overflow adding {delta_millis} ms to {current_unix_millis} ms"
            ),
            Self::PlatformMismatch {
                declared_identifier,
                actual_platform,
            } => write!(
                f,
                "rule spec platform {} disagrees with substitute platform {}",
                actual_platform.name(),
                declared_identifier.name()
            ),
            Self::InvalidPrincipalReceipt(inner) => {
                write!(f, "principal receipt validation failed: {inner}")
            }
            Self::InvalidRuleProjection(inner) => {
                write!(f, "seeded host rule projection validation failed: {inner}")
            }
        }
    }
}

impl Error for FirewallSubstituteControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::VirtualClockOverflow { .. } | Self::PlatformMismatch { .. } => None,
            Self::InvalidPrincipalReceipt(inner) => Some(inner.as_ref()),
            Self::InvalidRuleProjection(inner) => Some(inner.as_ref()),
        }
    }
}

impl Display for FirewallSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPrincipalReceipt(inner) => {
                write!(f, "authorizing principal receipt decode failed: {inner}")
            }
            Self::InvalidPresenceReceipt(inner) => {
                write!(
                    f,
                    "presence confirmation receipt inspection failed: {inner}"
                )
            }
            Self::OutcomeCodec(inner) => {
                write!(f, "settled firewall outcome codec failed: {inner}")
            }
            Self::OutputConstruction(inner) => {
                write!(
                    f,
                    "firewall output construction or verification failed: {inner}"
                )
            }
            Self::IdempotencyStore(inner) => {
                write!(f, "backing idempotency-store invocation failed: {inner}")
            }
            Self::PrivilegeRefused {
                identifier,
                operation,
                privilege_scope,
            } => write!(
                f,
                "host firewall {} refused {} under privilege scope {}",
                identifier.name(),
                operation.name(),
                privilege_scope.name()
            ),
            Self::InteractiveConsentDeclined {
                identifier,
                operation,
            } => write!(
                f,
                "interactive local consent declined on {} for {}",
                identifier.name(),
                operation.name()
            ),
            Self::FirewallDaemonUnavailable {
                identifier,
                operation,
            } => write!(
                f,
                "host firewall daemon {} unavailable for {}",
                identifier.name(),
                operation.name()
            ),
            Self::InterruptedBeforeHostMutation {
                identifier,
                operation,
            } => write!(
                f,
                "host firewall {} interrupted after lease acquisition before {} mutation",
                identifier.name(),
                operation.name()
            ),
            Self::InterruptedAfterHostMutation {
                identifier,
                operation,
            } => write!(
                f,
                "host firewall {} interrupted after {} mutation before settlement",
                identifier.name(),
                operation.name()
            ),
            Self::PostEffectVerificationFailed {
                identifier,
                operation,
            } => write!(
                f,
                "host firewall {} failed post-effect verification for {} and reverted rule",
                identifier.name(),
                operation.name()
            ),
            Self::MissingProvisionalRuleForFinalize {
                rule_label,
                observed_status,
            } => write!(
                f,
                "finalize requested for rule {} without provisional rule (observed {})",
                rule_label.as_str(),
                observed_status.name()
            ),
            Self::ConflictingActiveRuleForLabel {
                rule_label,
                observed_status,
            } => write!(
                f,
                "rule label {} conflicts with existing active rule (status {})",
                rule_label.as_str(),
                observed_status.name()
            ),
            Self::NoAvailablePortInRequestedRange { requested_range } => write!(
                f,
                "no available listening port remains in requested range {requested_range}"
            ),
            Self::MissingStagedRuleSpecForResume(key) => write!(
                f,
                "no staged firewall rule spec exists to resume execution key scope {}",
                key.execution_scope_kind().name()
            ),
        }
    }
}

impl Error for FirewallSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPrincipalReceipt(inner) => Some(inner.as_ref()),
            Self::InvalidPresenceReceipt(inner) => Some(inner.as_ref()),
            Self::OutcomeCodec(inner) => Some(inner.as_ref()),
            Self::OutputConstruction(inner) => Some(inner.as_ref()),
            Self::IdempotencyStore(inner) => Some(inner.as_ref()),
            Self::PrivilegeRefused { .. }
            | Self::InteractiveConsentDeclined { .. }
            | Self::FirewallDaemonUnavailable { .. }
            | Self::InterruptedBeforeHostMutation { .. }
            | Self::InterruptedAfterHostMutation { .. }
            | Self::PostEffectVerificationFailed { .. }
            | Self::MissingProvisionalRuleForFinalize { .. }
            | Self::ConflictingActiveRuleForLabel { .. }
            | Self::NoAvailablePortInRequestedRange { .. }
            | Self::MissingStagedRuleSpecForResume(_) => None,
        }
    }
}

impl Display for FirewallPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds { actual, min, max } => write!(
                f,
                "port contract samples_per_form {actual} outside [{min}, {max}]"
            ),
            Self::ZeroInitialTimestamp => {
                f.write_str("port contract initial_unix_millis must be >= 1 millisecond")
            }
            Self::ProducerBaseline(inner) => {
                write!(f, "producer contract baseline failed: {inner}")
            }
            Self::ConsumerBaseline(inner) => {
                write!(f, "consumer contract baseline failed: {inner}")
            }
            Self::SubjectPreparation(detail) => write!(
                f,
                "subject preparation failed during {} for state {}: {}",
                detail.check.name(),
                detail.requested_state.name(),
                detail.source
            ),
            Self::ClockAdvancement(detail) => write!(
                f,
                "virtual clock advancement by {} ms failed during {}: {}",
                detail.delta_millis,
                detail.check.name(),
                detail.source
            ),
            Self::UnexpectedFirewallError(detail) => write!(
                f,
                "unexpected firewall error during {} ({}): {}",
                detail.check.name(),
                detail.diagnostic,
                detail.source
            ),
            Self::UnexpectedReconcileError(detail) => write!(
                f,
                "unexpected reconciliation error during {} ({}): {}",
                detail.check.name(),
                detail.diagnostic,
                detail.source
            ),
            Self::CheckFailed(detail) => write!(
                f,
                "port contract check {} failed: {}",
                detail.check.name(),
                detail.diagnostic
            ),
        }
    }
}

impl Error for FirewallPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SampleCountOutOfBounds { .. }
            | Self::ZeroInitialTimestamp
            | Self::CheckFailed(_) => None,
            Self::ProducerBaseline(inner) => Some(inner.as_ref()),
            Self::ConsumerBaseline(inner) => Some(inner.as_ref()),
            Self::SubjectPreparation(detail) => Some(&detail.source),
            Self::ClockAdvancement(detail) => Some(&detail.source),
            Self::UnexpectedFirewallError(detail) => Some(&detail.source),
            Self::UnexpectedReconcileError(detail) => Some(&detail.source),
        }
    }
}
