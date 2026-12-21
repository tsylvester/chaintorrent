//! Closed-set `ALL` arrays and canonical `name()` spellings, secret-free `Debug`/`Display`/`Error::source` implementations, and single-mutex lock recovery for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::interface::{
    CasPortContractCheck, CasPortContractHarnessError, CasPortContractInvariant,
    CasPortContractRunnerDeps, CasPortContractSubjectScenario, CasPortContractViolation,
    CasPortSubstitute, CasPortSubstituteConstructorParams, CasSubstituteControlError,
    CasSubstituteFromFactoryParams, CasSubstituteMemberError, CasSubstituteSetupError,
    CasSubstituteState, CasSubstituteSubjectFactory, CasSubstituteSubjectFactoryConstructorParams,
    PreparedCasPortContractSubject,
};
use super::interface_substitute::CasSubstituteInnerState;

pub(super) fn lock_state(
    mutex: &Mutex<CasSubstituteInnerState>,
) -> MutexGuard<'_, CasSubstituteInnerState> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl CasSubstituteState {
    /// All nine closed [`CasSubstituteState`] variants in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 9] = [
        Self::Healthy,
        Self::PreCustodyBackendOffline,
        Self::PreCustodyPolicyDenied,
        Self::CorruptStagedTarballRoot,
        Self::SymlinkEntryDetected,
        Self::LiveProjectPinLocked,
        Self::AmbiguousAfterCustodyCommit,
        Self::PostCommitResponseDropped,
        Self::SettledPostEffectFault,
    ];

    /// Canonical lowercase snake-case spelling mapped via exhaustive match with zero wildcard arms.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PreCustodyBackendOffline => "pre_custody_backend_offline",
            Self::PreCustodyPolicyDenied => "pre_custody_policy_denied",
            Self::CorruptStagedTarballRoot => "corrupt_staged_tarball_root",
            Self::SymlinkEntryDetected => "symlink_entry_detected",
            Self::LiveProjectPinLocked => "live_project_pin_locked",
            Self::AmbiguousAfterCustodyCommit => "ambiguous_after_custody_commit",
            Self::PostCommitResponseDropped => "post_commit_response_dropped",
            Self::SettledPostEffectFault => "settled_post_effect_fault",
        }
    }
}

impl CasPortContractSubjectScenario {
    /// Both closed [`CasPortContractSubjectScenario`] variants in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 2] = [Self::Healthy, Self::SymlinkContaminatedStaging];

    /// Canonical lowercase snake-case spelling mapped via exhaustive match with zero wildcard arms.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::SymlinkContaminatedStaging => "symlink_contaminated_staging",
        }
    }
}

impl CasPortContractCheck {
    /// All seven closed [`CasPortContractCheck`] suites in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 7] = [
        Self::BaselineProducerAndConsumerContracts,
        Self::AtomicVerifiedCommitAndCompensableVisibility,
        Self::ZeroSymlinkRejectionAndSingleUseRecovery,
        Self::OfflineLocalHitAndCrossProjectReuse,
        Self::QuotaRefusalLruEvictionAndNonReauthorizableWarnings,
        Self::KeyIdempotencyFencingAndPayloadMismatch,
        Self::LapsedLeaseReconciliationAndCustodySettlement,
    ];

    /// Canonical lowercase snake-case spelling mapped via exhaustive match with zero wildcard arms.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BaselineProducerAndConsumerContracts => {
                "baseline_producer_and_consumer_contracts"
            }
            Self::AtomicVerifiedCommitAndCompensableVisibility => {
                "atomic_verified_commit_and_compensable_visibility"
            }
            Self::ZeroSymlinkRejectionAndSingleUseRecovery => {
                "zero_symlink_rejection_and_single_use_recovery"
            }
            Self::OfflineLocalHitAndCrossProjectReuse => {
                "offline_local_hit_and_cross_project_reuse"
            }
            Self::QuotaRefusalLruEvictionAndNonReauthorizableWarnings => {
                "quota_refusal_lru_eviction_and_non_reauthorizable_warnings"
            }
            Self::KeyIdempotencyFencingAndPayloadMismatch => {
                "key_idempotency_fencing_and_payload_mismatch"
            }
            Self::LapsedLeaseReconciliationAndCustodySettlement => {
                "lapsed_lease_reconciliation_and_custody_settlement"
            }
        }
    }
}

impl CasPortContractInvariant {
    /// All nine closed [`CasPortContractInvariant`] values in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 9] = [
        Self::ProvisionalVisibilityIsolation,
        Self::CrossCodecOfflineHitIntegrity,
        Self::LiveProjectPinProtection,
        Self::LeastRecentlyUsedEvictionOrder,
        Self::NonReauthorizableWarningAccounting,
        Self::BasisPointHitRateAccounting,
        Self::CrossProjectReuseAccounting,
        Self::MonotonicFencingAuthority,
        Self::SettledReplayEquivalence,
    ];

    /// Canonical lowercase snake-case spelling mapped via exhaustive match with zero wildcard arms.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProvisionalVisibilityIsolation => "provisional_visibility_isolation",
            Self::CrossCodecOfflineHitIntegrity => "cross_codec_offline_hit_integrity",
            Self::LiveProjectPinProtection => "live_project_pin_protection",
            Self::LeastRecentlyUsedEvictionOrder => "least_recently_used_eviction_order",
            Self::NonReauthorizableWarningAccounting => "non_reauthorizable_warning_accounting",
            Self::BasisPointHitRateAccounting => "basis_point_hit_rate_accounting",
            Self::CrossProjectReuseAccounting => "cross_project_reuse_accounting",
            Self::MonotonicFencingAuthority => "monotonic_fencing_authority",
            Self::SettledReplayEquivalence => "settled_replay_equivalence",
        }
    }
}

impl Debug for CasPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasPortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field("lease_duration_millis", &self.lease_duration_millis)
            .field(
                "fingerprint_key_form",
                &self.fingerprint_key.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for CasSubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasSubstituteFromFactoryParams")
            .field("factory", &self.factory)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for CasPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let guard = lock_state(&self.shared_state);
        f.debug_struct("CasPortSubstitute")
            .field("declaration", &self.declaration)
            .field("active_state", &guard.active_state.name())
            .field("current_unix_millis", &guard.current_unix_millis)
            .field("lease_duration_millis", &guard.lease_duration_millis)
            .field(
                "fingerprint_key_form",
                &self.fingerprint_key.form_descriptor(),
            )
            .field("artifact_count", &guard.artifacts.len())
            .field("stage_key_count", &guard.stage_keys.len())
            .finish()
    }
}

impl Debug for CasSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasSubstituteSubjectFactoryConstructorParams")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field(
                "default_lease_duration_millis",
                &self.default_lease_duration_millis,
            )
            .field(
                "fingerprint_key_form",
                &self.fingerprint_key.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for CasSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasSubstituteSubjectFactory")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .field(
                "default_lease_duration_millis",
                &self.default_lease_duration_millis,
            )
            .field(
                "fingerprint_key_form",
                &self.fingerprint_key.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for PreparedCasPortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedCasPortContractSubject")
            .field("call_member", &self.call_member)
            .field(
                "reconcile_identifier",
                &self.reconcile_member.declaration.identifier(),
            )
            .field("current_unix_millis", &self.current_unix_millis)
            .finish()
    }
}

impl Debug for CasPortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasPortContractRunnerDeps")
            .field(
                "subject_factory",
                &"Arc<dyn ICasPortContractSubjectFactory>",
            )
            .finish()
    }
}

impl Display for CasSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroInitialTimestamp => {
                write!(f, "cas substitute initial_unix_millis must be nonzero")
            }
            Self::LeaseDurationOutOfBounds {
                requested_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "cas substitute lease_duration_millis {requested_millis} outside [{min_millis}, {max_millis}]"
            ),
            Self::InvalidFingerprintKeyForm { actual_form } => write!(
                f,
                "cas substitute fingerprint key form {actual_form:?} must be DerivedKeyMaterial(32)"
            ),
            Self::AllZeroFingerprintKeyMaterial => {
                write!(f, "cas substitute fingerprint key material must be nonzero")
            }
        }
    }
}

impl Error for CasSubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for CasSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "cas substitute virtual clock overflow at {current_unix_millis} + {delta_millis}"
            ),
            Self::LeaseDurationOutsideBounds {
                requested_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "cas substitute lease_duration_millis {requested_millis} outside [{min_millis}, {max_millis}]"
            ),
        }
    }
}

impl Error for CasSubstituteControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for CasSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::StorageBackendOffline { operation } => {
                write!(
                    f,
                    "cas substitute storage backend offline for {}",
                    operation.name()
                )
            }
            Self::AdapterPolicyRejected { operation } => {
                write!(
                    f,
                    "cas substitute adapter policy rejected {}",
                    operation.name()
                )
            }
            Self::InFlightCommitInterrupted { operation } => {
                write!(
                    f,
                    "cas substitute in-flight commit interrupted for {}",
                    operation.name()
                )
            }
            Self::PostCommitResponseDropped { operation } => {
                write!(
                    f,
                    "cas substitute post-commit response dropped for {}",
                    operation.name()
                )
            }
            Self::PostEffectSettlementFault { operation } => {
                write!(
                    f,
                    "cas substitute post-effect settlement fault for {}",
                    operation.name()
                )
            }
            Self::SupersededRecoveryFencingToken {
                presented,
                current_grant,
            } => write!(
                f,
                "cas substitute recovery fencing token {} superseded by {}",
                presented.sequence(),
                current_grant.sequence()
            ),
            Self::FencingSequenceExhausted { last_issued_token } => write!(
                f,
                "cas substitute fencing sequence exhausted at {}",
                last_issued_token.sequence()
            ),
            Self::ByteAccountingOverflow { operation } => {
                write!(
                    f,
                    "cas substitute byte accounting overflow during {}",
                    operation.name()
                )
            }
            Self::DeadlineArithmeticOverflow {
                current_unix_millis,
                lease_duration_millis,
            } => write!(
                f,
                "cas substitute deadline arithmetic overflow at {current_unix_millis} + {lease_duration_millis}"
            ),
        }
    }
}

impl Error for CasSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for CasPortContractHarnessError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::CasDeclaration(err) => write!(f, "cas declaration harness error: {err}"),
            Self::CasPortValidation(err) => write!(f, "cas port validation harness error: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper harness error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper harness error: {err}"),
            Self::IdempotencyPrimitive(err) => {
                write!(f, "idempotency primitive harness error: {err}")
            }
            Self::DeploymentIdentity(err) => {
                write!(f, "deployment identity harness error: {err}")
            }
            Self::MerkleCommitment(err) => write!(f, "merkle commitment harness error: {err}"),
            Self::StoreDeclaration(err) => write!(f, "store declaration harness error: {err}"),
            Self::StoreCall(err) => write!(f, "store call harness error: {err}"),
            Self::StoreSubstituteSetup(err) => {
                write!(f, "store substitute setup harness error: {err}")
            }
            Self::StoreSubstituteControl(err) => {
                write!(f, "store substitute control harness error: {err}")
            }
        }
    }
}

impl Error for CasPortContractHarnessError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CasDeclaration(err) => Some(err.as_ref()),
            Self::CasPortValidation(err) => Some(err.as_ref()),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err.as_ref()),
            Self::MerkleCommitment(err) => Some(err.as_ref()),
            Self::StoreDeclaration(err) => Some(err.as_ref()),
            Self::StoreCall(err) => Some(err.as_ref()),
            Self::StoreSubstituteSetup(err) => Some(err),
            Self::StoreSubstituteControl(err) => Some(err.as_ref()),
        }
    }
}

impl Display for CasPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSeededCasesConfigured => {
                write!(f, "cas port contract runner requires seeded_cases >= 1")
            }
            Self::ZeroInitialTimestampConfigured => {
                write!(
                    f,
                    "cas port contract runner requires initial_unix_millis >= 1"
                )
            }
            Self::LeaseDurationConfiguration {
                requested_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "cas port contract lease_duration_millis {requested_millis} outside [{min_millis}, {max_millis}]"
            ),
            Self::EmptyVerifiedTarballFixtures => {
                write!(
                    f,
                    "cas port contract runner requires non-empty verified_tarball_fixtures"
                )
            }
            Self::MissingAcceptedCodecFixture { codec_kind } => write!(
                f,
                "cas port contract runner missing verified tarball fixture for codec {}",
                codec_kind.name()
            ),
            Self::ProducerBaseline(err) => write!(f, "producer baseline contract failed: {err}"),
            Self::ConsumerBaseline(err) => write!(f, "consumer baseline contract failed: {err}"),
            Self::SubjectPreparation { check, source } => write!(
                f,
                "subject preparation failed in {}: {source}",
                check.name()
            ),
            Self::ClockAdvancement { check, source } => {
                write!(f, "clock advancement failed in {}: {source}", check.name())
            }
            Self::IdempotencyStoreHarness { check, source } => write!(
                f,
                "idempotency store harness failed in {}: {source}",
                check.name()
            ),
            Self::UnexpectedCasCallError {
                check,
                operation,
                source,
            } => write!(
                f,
                "unexpected cas error in {} ({}): {source}",
                check.name(),
                operation.name()
            ),
            Self::UnexpectedReconcileError { check, source } => write!(
                f,
                "unexpected reconcile error in {}: {source}",
                check.name()
            ),
            Self::ExpectedRefusalMissing { check, operation } => write!(
                f,
                "expected refusal missing in {} ({})",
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
                "refusal mismatch in {} ({}): expected {}, got {}",
                check.name(),
                operation.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::SingleUseTicketRecoveryMismatch { check, operation } => write!(
                f,
                "single-use ticket recovery mismatch in {} ({})",
                check.name(),
                operation.name()
            ),
            Self::StateOrPolicyInvariantViolation {
                check,
                operation,
                invariant,
            } => write!(
                f,
                "invariant {} violated in {} ({})",
                invariant.name(),
                check.name(),
                operation.name()
            ),
        }
    }
}

impl Error for CasPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerBaseline(err) => Some(err.as_ref()),
            Self::ConsumerBaseline(err) => Some(err.as_ref()),
            Self::SubjectPreparation { source, .. }
            | Self::ClockAdvancement { source, .. }
            | Self::UnexpectedCasCallError { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreHarness { source, .. } => Some(source.as_ref()),
            Self::UnexpectedReconcileError { source, .. } => Some(source.as_ref()),
            Self::ZeroSeededCasesConfigured
            | Self::ZeroInitialTimestampConfigured
            | Self::LeaseDurationConfiguration { .. }
            | Self::EmptyVerifiedTarballFixtures
            | Self::MissingAcceptedCodecFixture { .. }
            | Self::ExpectedRefusalMissing { .. }
            | Self::RefusalDispositionOrDetailMismatch { .. }
            | Self::SingleUseTicketRecoveryMismatch { .. }
            | Self::StateOrPolicyInvariantViolation { .. } => None,
        }
    }
}
