//! Secret-free `Debug` and `Display` formatting and `std::error::Error::source` delegation for [`super`] substitute, harness, and error types.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    PreparedSeedHostContractSubject, SeedHostPortContractError, SeedHostPortContractRunnerDeps,
    SeedHostPortSubstitute, SeedHostPortSubstituteConstructorParams,
    SeedHostSubstituteControlError, SeedHostSubstituteFromHarnessParams, SeedHostSubstituteHarness,
    SeedHostSubstituteHarnessConstructorParams, SeedHostSubstituteMemberError,
    SeedHostSubstituteSetupError,
};

impl Debug for SeedHostPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostPortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field(
                "default_challenge_mode",
                &self.default_challenge_mode.name(),
            )
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field("digest_secret_form", &self.digest_secret.form_descriptor())
            .field("store_namespace", &self.store_namespace.as_str())
            .field("store_timing_policy", &self.store_timing_policy)
            .field(
                "has_backing_idempotency_store",
                &self.backing_idempotency_store.is_some(),
            )
            .finish()
    }
}

impl Debug for SeedHostSubstituteFromHarnessParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostSubstituteFromHarnessParams")
            .field("harness", &self.harness)
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field(
                "default_challenge_mode",
                &self.default_challenge_mode.name(),
            )
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for SeedHostPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = lock_state(&self.shared_state);
        f.debug_struct("SeedHostPortSubstitute")
            .field("declaration", &self.declaration)
            .field("digest_secret_form", &self.digest_secret.form_descriptor())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("active_state", &guard.active_state.name())
            .field(
                "default_challenge_mode",
                &guard.default_challenge_mode.name(),
            )
            .field("holding_count", &guard.holdings.len())
            .field("pending_in_flight_stage_count", &guard.pending_stages.len())
            .finish()
    }
}

impl Debug for SeedHostSubstituteHarnessConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostSubstituteHarnessConstructorParams")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field("digest_secret_form", &self.digest_secret.form_descriptor())
            .field("store_namespace", &self.store_namespace.as_str())
            .field("store_timing_policy", &self.store_timing_policy)
            .finish()
    }
}

impl Debug for SeedHostSubstituteHarness {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostSubstituteHarness")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .field("digest_secret_form", &self.digest_secret.form_descriptor())
            .field("store_namespace", &self.store_namespace.as_str())
            .field("store_timing_policy", &self.store_timing_policy)
            .finish()
    }
}

impl Debug for PreparedSeedHostContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSeedHostContractSubject")
            .field("declaration", &self.declaration)
            .field("store_identifier", &self.store_identifier.name())
            .field(
                "store_namespace",
                &self.store_plan_params.namespace().as_str(),
            )
            .field("current_unix_millis", &self.current_unix_millis)
            .field("has_fault_injector", &self.fault_injector.is_some())
            .finish()
    }
}

impl Debug for SeedHostPortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostPortContractRunnerDeps")
            .field(
                "subject_factory",
                &"Arc<dyn ISeedHostPortContractSubjectFactory>",
            )
            .finish()
    }
}

impl Display for SeedHostSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling '{unrecognized_name}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::ZeroInitialTimestamp => f.write_str(
                "seed-host substitute initial_unix_millis must be >= MIN_ISSUED_AT_UNIX_MILLIS",
            ),
            Self::InvalidDigestSecretForm { actual_form } => write!(
                f,
                "seed-host substitute digest_secret requires 32-byte WrappingKey, observed {actual_form:?}"
            ),
            Self::AllZeroDigestSecretMaterial => f.write_str(
                "seed-host substitute digest_secret must not carry all-zero key material",
            ),
            Self::IdempotencyStoreSetup(inner) => {
                write!(f, "backing idempotency store setup failed: {inner}")
            }
            Self::IdempotencyStoreControl(inner) => {
                write!(f, "backing idempotency store control failed: {inner}")
            }
            Self::IdempotencyDeclaration(inner) => {
                write!(f, "backing idempotency store declaration failed: {inner}")
            }
        }
    }
}

impl Error for SeedHostSubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStoreSetup(inner) => Some(inner),
            Self::IdempotencyStoreControl(inner) => Some(inner),
            Self::IdempotencyDeclaration(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::ZeroInitialTimestamp
            | Self::InvalidDigestSecretForm { .. }
            | Self::AllZeroDigestSecretMaterial => None,
        }
    }
}

impl Display for SeedHostSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberIdentifierMismatch {
                expected_member_id,
                requested_member_id,
            } => write!(
                f,
                "cannot re-scope seed-host substitute from {} to {}",
                expected_member_id.name(),
                requested_member_id.name()
            ),
            Self::AuthorityScopeWideningForbidden { .. } => f.write_str(
                "seed-host substitute authority scope widening or lateral shifting is forbidden",
            ),
            Self::ObjectRoleOutsideAuthorityScope { object_role } => write!(
                f,
                "object role {} lies outside seed-host substitute authority scope",
                object_role.name()
            ),
            Self::HoldingKindOutsideAuthorityScope { holding_kind } => write!(
                f,
                "holding kind {} lies outside seed-host substitute authority scope",
                holding_kind.name()
            ),
            Self::CommitmentSchemeOutsideAuthorityScope { scheme_id } => write!(
                f,
                "commitment scheme {} lies outside seed-host substitute authority scope",
                scheme_id.name()
            ),
            Self::ResumingTransferExceedsAuthorityQuota {
                current_total_bytes,
                additional_bytes,
                ..
            } => write!(
                f,
                "resuming transfer of {additional_bytes} bytes on top of {current_total_bytes} bytes exceeds authority quota"
            ),
            Self::HoldingAlreadyPresentForResumingStage { object_role, .. } => write!(
                f,
                "holding already exists for {} resuming transfer target root",
                object_role.name()
            ),
            Self::IdempotencyStoreControl(inner) => {
                write!(f, "backing idempotency store control error: {inner}")
            }
            Self::Declaration(inner) => write!(f, "seed-host declaration error: {inner}"),
        }
    }
}

impl Error for SeedHostSubstituteControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStoreControl(inner) => Some(inner),
            Self::Declaration(inner) => Some(inner),
            Self::MemberIdentifierMismatch { .. }
            | Self::AuthorityScopeWideningForbidden { .. }
            | Self::ObjectRoleOutsideAuthorityScope { .. }
            | Self::HoldingKindOutsideAuthorityScope { .. }
            | Self::CommitmentSchemeOutsideAuthorityScope { .. }
            | Self::ResumingTransferExceedsAuthorityQuota { .. }
            | Self::HoldingAlreadyPresentForResumingStage { .. } => None,
        }
    }
}

impl Display for SeedHostSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServiceBackendOffline { operation } => write!(
                f,
                "seed-host substitute backend offline during {}",
                operation.name()
            ),
            Self::ServicePolicyRejected { operation } => write!(
                f,
                "seed-host substitute policy rejected {}",
                operation.name()
            ),
            Self::InFlightMutationInterrupted {
                operation,
                fencing_token,
                ..
            } => write!(
                f,
                "seed-host substitute {} interrupted in flight under fencing_token={}",
                operation.name(),
                fencing_token.sequence()
            ),
            Self::PostSettlementNotificationDropped {
                operation,
                fencing_token,
                ..
            } => write!(
                f,
                "seed-host substitute {} response dropped after settlement under fencing_token={}",
                operation.name(),
                fencing_token.sequence()
            ),
            Self::LeaseDeduplicationIdentityMismatch { .. } => f.write_str(
                "reconciled lease_context deduplication_identity disagreed with pending stage",
            ),
            Self::LruSequenceExhausted { last_sequence } => write!(
                f,
                "seed-host substitute LRU sequence exhausted at {last_sequence}"
            ),
            Self::SettledOutputRecordMissing { .. } => f.write_str(
                "seed-host substitute settled output record missing for replayed stage key",
            ),
            Self::IdempotencyStore(inner) => {
                write!(f, "backing idempotency store error: {inner}")
            }
        }
    }
}

impl Error for SeedHostSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStore(inner) => Some(inner.as_ref()),
            Self::ServiceBackendOffline { .. }
            | Self::ServicePolicyRejected { .. }
            | Self::InFlightMutationInterrupted { .. }
            | Self::PostSettlementNotificationDropped { .. }
            | Self::LeaseDeduplicationIdentityMismatch { .. }
            | Self::LruSequenceExhausted { .. }
            | Self::SettledOutputRecordMissing { .. } => None,
        }
    }
}

impl Display for SeedHostPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyEntryModes => {
                f.write_str("seed-host port contract runner requires at least one entry mode")
            }
            Self::ZeroProptestCases => {
                f.write_str("seed-host port contract runner requires proptest_cases >= 1")
            }
            Self::ZeroInitialTimestamp => {
                f.write_str("seed-host port contract runner requires initial_unix_millis >= 1")
            }
            Self::Declaration(inner) => write!(f, "port contract declaration failure: {inner}"),
            Self::Composition(inner) => write!(f, "port contract acceptance refusal: {inner}"),
            Self::Boundary(inner) => write!(f, "port contract boundary failure: {inner}"),
            Self::BaselineContract(inner) => {
                write!(f, "port contract baseline check failed: {inner}")
            }
            Self::SubjectPreparation { check, source } => {
                write!(f, "{} subject preparation failed: {source}", check.name())
            }
            Self::MerkleFixture { check, source } => {
                write!(f, "{} merkle fixture build failed: {source}", check.name())
            }
            Self::ClockAdvancement { check, source } => {
                write!(f, "{} clock advancement failed: {source}", check.name())
            }
            Self::ChallengeFaultInjection {
                check,
                mode,
                source,
            } => write!(
                f,
                "{} challenge fault {} failed: {source}",
                check.name(),
                mode.name()
            ),
            Self::StageInterruption { check, source } => {
                write!(f, "{} stage interruption failed: {source}", check.name())
            }
            Self::MissingFaultInjectorInDeterministicCheck { check } => write!(
                f,
                "{} deterministic package check requires fault_injector: Some(_)",
                check.name()
            ),
            Self::UnexpectedPortFailure {
                check,
                operation,
                source,
            } => write!(
                f,
                "{} unexpected {} port failure: {source}",
                check.name(),
                operation.name()
            ),
            Self::ReconciliationFailure { check, source } => {
                write!(f, "{} reconciliation failure: {source}", check.name())
            }
            Self::ExpectedRefusalMissing { check, operation } => write!(
                f,
                "{} expected {} refusal was missing",
                check.name(),
                operation.name()
            ),
            Self::RefusalDispositionOrDetailMismatch {
                check,
                operation,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "{} {} refusal mismatch: expected {}, got {}",
                check.name(),
                operation.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::SingleUseTicketRecoveryMismatch { check, operation } => write!(
                f,
                "{} {} failed single-use ticket move recovery",
                check.name(),
                operation.name()
            ),
            Self::ProtocolStateInvariantViolation { check, operation } => write!(
                f,
                "{} {} violated protocol state invariant",
                check.name(),
                operation.name()
            ),
        }
    }
}

impl Error for SeedHostPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::Composition(inner) => Some(inner),
            Self::Boundary(inner) => Some(inner),
            Self::BaselineContract(inner) => Some(inner),
            Self::SubjectPreparation { source, .. }
            | Self::ClockAdvancement { source, .. }
            | Self::ChallengeFaultInjection { source, .. }
            | Self::StageInterruption { source, .. }
            | Self::UnexpectedPortFailure { source, .. } => Some(source.as_ref()),
            Self::MerkleFixture { source, .. } => Some(source.as_ref()),
            Self::ReconciliationFailure { source, .. } => Some(source.as_ref()),
            Self::EmptyEntryModes
            | Self::ZeroProptestCases
            | Self::ZeroInitialTimestamp
            | Self::MissingFaultInjectorInDeterministicCheck { .. }
            | Self::ExpectedRefusalMissing { .. }
            | Self::RefusalDispositionOrDetailMismatch { .. }
            | Self::SingleUseTicketRecoveryMismatch { .. }
            | Self::ProtocolStateInvariantViolation { .. } => None,
        }
    }
}
