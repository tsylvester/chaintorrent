//! Closed-set `ALL`/`name` implementations and secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodyPortSubstitute, CustodyPortSubstituteConstructorParams,
    CustodySubstituteFromFactoryParams, CustodySubstituteMemberError, CustodySubstituteSetupError,
    CustodySubstituteState, CustodySubstituteSubjectFactory,
    CustodySubstituteSubjectFactoryConstructorParams, PreparedCustodyPortContractSubject,
};
use super::mock::PreparedCustodyPortContractSubjectOverrides;

impl CustodySubstituteState {
    /// All eight closed substitute states in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::Healthy,
        Self::LockedKeyring,
        Self::UpgradeIdentityMismatch,
        Self::HeldEnvelopeDecryptionFailed,
        Self::RecoveryPrincipalConflict,
        Self::InterruptedInFlight,
        Self::ContendedLease,
        Self::BackingStoreOffline,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::LockedKeyring => "locked_keyring",
            Self::UpgradeIdentityMismatch => "upgrade_identity_mismatch",
            Self::HeldEnvelopeDecryptionFailed => "held_envelope_decryption_failed",
            Self::RecoveryPrincipalConflict => "recovery_principal_conflict",
            Self::InterruptedInFlight => "interrupted_in_flight",
            Self::ContendedLease => "contended_lease",
            Self::BackingStoreOffline => "backing_store_offline",
        }
    }
}

impl CustodyPortContractCheck {
    /// All ten closed port-contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::ProducerBaseline,
        Self::ConsumerRefusals,
        Self::RootRoleConfinement,
        Self::SingleUseIssuanceStorage,
        Self::EntitlementEnvelopePersistence,
        Self::InPlaceUpgradeRollbackAndFinalization,
        Self::FreshProfileRootRecovery,
        Self::RevokedDeviceLocalPurge,
        Self::OuterEdgeFaultHandling,
        Self::LapsedLeaseReconciliation,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerBaseline => "producer_baseline",
            Self::ConsumerRefusals => "consumer_refusals",
            Self::RootRoleConfinement => "root_role_confinement",
            Self::SingleUseIssuanceStorage => "single_use_issuance_storage",
            Self::EntitlementEnvelopePersistence => "entitlement_envelope_persistence",
            Self::InPlaceUpgradeRollbackAndFinalization => {
                "in_place_upgrade_rollback_and_finalization"
            }
            Self::FreshProfileRootRecovery => "fresh_profile_root_recovery",
            Self::RevokedDeviceLocalPurge => "revoked_device_local_purge",
            Self::OuterEdgeFaultHandling => "outer_edge_fault_handling",
            Self::LapsedLeaseReconciliation => "lapsed_lease_reconciliation",
        }
    }
}

impl Debug for CustodyPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyPortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .finish()
    }
}

impl Debug for CustodySubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodySubstituteFromFactoryParams")
            .field("factory", &self.factory)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for CustodySubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodySubstituteSubjectFactoryConstructorParams")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .finish()
    }
}

impl Debug for CustodySubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodySubstituteSubjectFactory")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .finish()
    }
}

impl Debug for CustodyPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = self
            .shared_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("CustodyPortSubstitute")
            .field("declaration", &self.declaration)
            .field("active_state", &guard.active_state.name())
            .field(
                "active_wrapping_key_generation",
                &guard.active_wrapping_key_generation,
            )
            .field("wrapping_key_form", &self.wrapping_key.form_descriptor())
            .finish_non_exhaustive()
    }
}

impl Debug for PreparedCustodyPortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCustodyPortContractSubject")
            .field("member", &self.member)
            .field("has_fault_controller", &self.fault_controller.is_some())
            .finish()
    }
}

impl Debug for PreparedCustodyPortContractSubjectOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let override_presence = self.fault_controller.as_ref().map(Option::is_some);
        f.debug_struct("PreparedCustodyPortContractSubjectOverrides")
            .field("fault_controller_override", &override_presence)
            .finish()
    }
}

impl Debug for CustodyPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyPortContractDeps")
            .finish_non_exhaustive()
    }
}

impl Display for CustodySubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidWrappingKeyForm { actual_form } => write!(
                f,
                "custody substitute requires 32-byte wrapping_key secret form, got {actual_form:?}"
            ),
            Self::AllZeroWrappingKeyMaterial => {
                f.write_str("custody substitute wrapping_key material must not be all-zero")
            }
            Self::ZeroInitialTimestamp => {
                f.write_str("custody substitute initial_unix_millis must be nonzero")
            }
        }
    }
}

impl Error for CustodySubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for CustodySubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyringLocked {
                operation_kind,
                user_presence_mode,
            } => write!(
                f,
                "custody substitute keyring locked during op={} presence={}",
                operation_kind.name(),
                user_presence_mode.name()
            ),
            Self::BackingStoreUnavailable { operation_kind } => write!(
                f,
                "custody substitute backing store unavailable during op={}",
                operation_kind.name()
            ),
            Self::InFlightMutationInterrupted { operation_kind } => write!(
                f,
                "custody substitute in-flight mutation interrupted during op={}",
                operation_kind.name()
            ),
            Self::MissingCustodiedRecord {
                device_role,
                record_kind,
            } => write!(
                f,
                "custody substitute missing custodied record role={} record={}",
                device_role.name(),
                record_kind.name()
            ),
            Self::CipherIntegrityCorrupted { record_kind } => write!(
                f,
                "custody substitute at-rest cipher integrity corrupted for record={}",
                record_kind.name()
            ),
            Self::KeyGenerationOverflow { last_generation } => write!(
                f,
                "custody substitute wrapping-key generation overflow after generation={last_generation}"
            ),
            Self::FencingSequenceExhausted { last_token } => write!(
                f,
                "custody substitute fencing sequence exhausted after token={}",
                last_token.sequence()
            ),
        }
    }
}

impl Error for CustodySubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for CustodyPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => f
                .debug_struct("SampleCountOutOfBounds")
                .field("actual_count", actual_count)
                .field("min_count", min_count)
                .field("max_count", max_count)
                .finish(),
            Self::ZeroInitialTimestamp => f.write_str("ZeroInitialTimestamp"),
            Self::SubjectSetup { check, source } => f
                .debug_struct("SubjectSetup")
                .field("check", &check.name())
                .field("source", source)
                .finish(),
            Self::ProducerBaseline(err) => f.debug_tuple("ProducerBaseline").field(err).finish(),
            Self::ConsumerRefusals(err) => f.debug_tuple("ConsumerRefusals").field(err).finish(),
            Self::PortCall {
                check,
                operation_kind,
                source,
            } => f
                .debug_struct("PortCall")
                .field("check", &check.name())
                .field("operation_kind", &operation_kind.name())
                .field("source", source)
                .finish(),
            Self::ReconcileCall { check, source } => f
                .debug_struct("ReconcileCall")
                .field("check", &check.name())
                .field("source", source)
                .finish(),
            Self::IdempotencyStoreSetup { check, source } => f
                .debug_struct("IdempotencyStoreSetup")
                .field("check", &check.name())
                .field("source", source)
                .finish(),
            Self::ExpectedRefusalAbsent {
                check,
                operation_kind,
                expected_detail_kind,
            } => f
                .debug_struct("ExpectedRefusalAbsent")
                .field("check", &check.name())
                .field("operation_kind", &operation_kind.name())
                .field("expected_detail_kind", &expected_detail_kind.name())
                .finish(),
            Self::DispositionOrDetailMismatch {
                check,
                operation_kind,
                expected_disposition,
                actual_disposition,
                expected_detail_kind,
                actual_detail_kind,
            } => f
                .debug_struct("DispositionOrDetailMismatch")
                .field("check", &check.name())
                .field("operation_kind", &operation_kind.name())
                .field("expected_disposition", &expected_disposition.name())
                .field("actual_disposition", &actual_disposition.name())
                .field(
                    "expected_detail_kind",
                    &expected_detail_kind.map(crate::error::CustodyRefusalDetailKind::name),
                )
                .field(
                    "actual_detail_kind",
                    &actual_detail_kind.map(crate::error::CustodyRefusalDetailKind::name),
                )
                .finish(),
            Self::UnconsumedRecoveryMismatch {
                check,
                operation_kind,
                expected_inputs,
                actual_inputs,
            } => f
                .debug_struct("UnconsumedRecoveryMismatch")
                .field("check", &check.name())
                .field("operation_kind", &operation_kind.name())
                .field("expected_inputs", &expected_inputs.to_string())
                .field("actual_inputs", &actual_inputs.to_string())
                .finish(),
            Self::StateInvariantBroken {
                check,
                operation_kind,
            } => f
                .debug_struct("StateInvariantBroken")
                .field("check", &check.name())
                .field("operation_kind", &operation_kind.name())
                .finish(),
        }
    }
}

impl Display for CustodyPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "custody port contract sample_count={actual_count} outside [{min_count}, {max_count}]"
            ),
            Self::ZeroInitialTimestamp => {
                f.write_str("custody port contract initial_unix_millis must be nonzero")
            }
            Self::SubjectSetup { check, source } => write!(
                f,
                "custody port contract check={} subject setup failed: {source}",
                check.name()
            ),
            Self::ProducerBaseline(err) => {
                write!(f, "custody port contract producer baseline failed: {err}")
            }
            Self::ConsumerRefusals(err) => {
                write!(f, "custody port contract consumer refusals failed: {err}")
            }
            Self::PortCall {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "custody port contract check={} op={} port call failed: {source}",
                check.name(),
                operation_kind.name()
            ),
            Self::ReconcileCall { check, source } => write!(
                f,
                "custody port contract check={} reconcile call failed: {source}",
                check.name()
            ),
            Self::IdempotencyStoreSetup { check, source } => write!(
                f,
                "custody port contract check={} idempotency store setup failed: {source}",
                check.name()
            ),
            Self::ExpectedRefusalAbsent {
                check,
                operation_kind,
                expected_detail_kind,
            } => write!(
                f,
                "custody port contract check={} op={} expected refusal={} but call succeeded",
                check.name(),
                operation_kind.name(),
                expected_detail_kind.name()
            ),
            Self::DispositionOrDetailMismatch {
                check,
                operation_kind,
                expected_disposition,
                actual_disposition,
                expected_detail_kind,
                actual_detail_kind,
            } => write!(
                f,
                "custody port contract check={} op={} expected ({}, {:?}) got ({}, {:?})",
                check.name(),
                operation_kind.name(),
                expected_disposition.name(),
                expected_detail_kind.map(crate::error::CustodyRefusalDetailKind::name),
                actual_disposition.name(),
                actual_detail_kind.map(crate::error::CustodyRefusalDetailKind::name),
            ),
            Self::UnconsumedRecoveryMismatch {
                check,
                operation_kind,
                expected_inputs,
                actual_inputs,
            } => write!(
                f,
                "custody port contract check={} op={} unconsumed recovery mismatch: expected=({expected_inputs}) actual=({actual_inputs})",
                check.name(),
                operation_kind.name()
            ),
            Self::StateInvariantBroken {
                check,
                operation_kind,
            } => write!(
                f,
                "custody port contract check={} op={} violated custody state invariant",
                check.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for CustodyPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SampleCountOutOfBounds { .. }
            | Self::ZeroInitialTimestamp
            | Self::ExpectedRefusalAbsent { .. }
            | Self::DispositionOrDetailMismatch { .. }
            | Self::UnconsumedRecoveryMismatch { .. }
            | Self::StateInvariantBroken { .. } => None,
            Self::SubjectSetup { source, .. } | Self::PortCall { source, .. } => Some(source),
            Self::ProducerBaseline(source) => Some(source.as_ref()),
            Self::ConsumerRefusals(source) => Some(source.as_ref()),
            Self::ReconcileCall { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreSetup { source, .. } => Some(source.as_ref()),
        }
    }
}
