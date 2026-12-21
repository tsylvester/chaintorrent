//! Closed-set `ALL`/`name`/`tag` implementations, secret-free `Debug`/`Display` formatting, `std::error::Error::source` delegation, and mutex lock recovery for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::sync::{Mutex, MutexGuard};

use super::interface::{
    CredentialStorePortContractCheck, CredentialStorePortContractRunnerDeps,
    CredentialStorePortSubstitute, CredentialStorePortSubstituteConstructorParams,
    CredentialStoreSubstituteControlError, CredentialStoreSubstituteFromFactoryParams,
    CredentialStoreSubstituteSetupError, CredentialStoreSubstituteState,
    CredentialStoreSubstituteSubjectFactory,
    CredentialStoreSubstituteSubjectFactoryConstructorParams,
    PreparedCredentialStoreContractSubject,
};
use super::interface_contract::ErasedErrorSourceRef;
use super::interface_substitute::SubstituteKeystoreState;

pub(super) fn lock_state(
    mutex: &Mutex<SubstituteKeystoreState>,
) -> MutexGuard<'_, SubstituteKeystoreState> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl CredentialStoreSubstituteState {
    /// Complete closed member set in strictly ascending `Ord` and `tag` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::Healthy,
        Self::KeychainLocked,
        Self::BackendUnavailablePreCustody,
        Self::AccessControlRefusedPreCustody,
        Self::AmbiguousBeforeKeystoreMutation,
        Self::AmbiguousAfterKeystoreMutation,
        Self::PostSettlementFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this operational state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::KeychainLocked => "keychain_locked",
            Self::BackendUnavailablePreCustody => "backend_unavailable_pre_custody",
            Self::AccessControlRefusedPreCustody => "access_control_refused_pre_custody",
            Self::AmbiguousBeforeKeystoreMutation => "ambiguous_before_keystore_mutation",
            Self::AmbiguousAfterKeystoreMutation => "ambiguous_after_keystore_mutation",
            Self::PostSettlementFailure => "post_settlement_failure",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=7_u8`) for this operational state.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Healthy => 1_u8,
            Self::KeychainLocked => 2_u8,
            Self::BackendUnavailablePreCustody => 3_u8,
            Self::AccessControlRefusedPreCustody => 4_u8,
            Self::AmbiguousBeforeKeystoreMutation => 5_u8,
            Self::AmbiguousAfterKeystoreMutation => 6_u8,
            Self::PostSettlementFailure => 7_u8,
        }
    }
}

impl CredentialStorePortContractCheck {
    /// Complete closed member set in strictly ascending `Ord` and `tag` order (`1_u8..=8_u8`).
    pub const ALL: [Self; 8] = [
        Self::ProducerAndConsumerBaselineConformance,
        Self::HolderScopeConfinementAndPrincipalIsolation,
        Self::ProvisionalWriteFinalizeLoadAndCompensateLifecycle,
        Self::DistinctSlotRotationRollbackAndVerifiedRetirement,
        Self::NonSecretSlotInspectionAndFencingEnforcement,
        Self::LiveLeaseConflictKeyPayloadMismatchAndPreEffectRecovery,
        Self::LapsedLeaseReconcileReexecuteAndObservedApplied,
        Self::ObservedConflictDataOnlySettlementAndFencingEscalation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerBaselineConformance => {
                "producer_and_consumer_baseline_conformance"
            }
            Self::HolderScopeConfinementAndPrincipalIsolation => {
                "holder_scope_confinement_and_principal_isolation"
            }
            Self::ProvisionalWriteFinalizeLoadAndCompensateLifecycle => {
                "provisional_write_finalize_load_and_compensate_lifecycle"
            }
            Self::DistinctSlotRotationRollbackAndVerifiedRetirement => {
                "distinct_slot_rotation_rollback_and_verified_retirement"
            }
            Self::NonSecretSlotInspectionAndFencingEnforcement => {
                "non_secret_slot_inspection_and_fencing_enforcement"
            }
            Self::LiveLeaseConflictKeyPayloadMismatchAndPreEffectRecovery => {
                "live_lease_conflict_key_payload_mismatch_and_pre_effect_recovery"
            }
            Self::LapsedLeaseReconcileReexecuteAndObservedApplied => {
                "lapsed_lease_reconcile_reexecute_and_observed_applied"
            }
            Self::ObservedConflictDataOnlySettlementAndFencingEscalation => {
                "observed_conflict_data_only_settlement_and_fencing_escalation"
            }
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=8_u8`) for this port-contract check.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ProducerAndConsumerBaselineConformance => 1_u8,
            Self::HolderScopeConfinementAndPrincipalIsolation => 2_u8,
            Self::ProvisionalWriteFinalizeLoadAndCompensateLifecycle => 3_u8,
            Self::DistinctSlotRotationRollbackAndVerifiedRetirement => 4_u8,
            Self::NonSecretSlotInspectionAndFencingEnforcement => 5_u8,
            Self::LiveLeaseConflictKeyPayloadMismatchAndPreEffectRecovery => 6_u8,
            Self::LapsedLeaseReconcileReexecuteAndObservedApplied => 7_u8,
            Self::ObservedConflictDataOnlySettlementAndFencingEscalation => 8_u8,
        }
    }
}

impl Display for CredentialStoreSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroInitialTimestamp => {
                write!(
                    f,
                    "credential_store_substitute_setup: zero initial virtual-clock timestamp"
                )
            }
            Self::InvalidMasterSealKeyForm { actual_form } => {
                write!(
                    f,
                    "credential_store_substitute_setup: invalid master seal key form ({actual_form:?})"
                )
            }
            Self::AllZeroMasterSealKeyMaterial => {
                write!(
                    f,
                    "credential_store_substitute_setup: master seal key bytes were all zero"
                )
            }
            Self::UnsupportedOutcomeRecordVersion {
                identifier,
                record_version,
            } => {
                write!(
                    f,
                    "credential_store_substitute_setup: unsupported outcome record version {} for member {}",
                    record_version.name(),
                    identifier.name()
                )
            }
            Self::ConfinedScopeExceedsDeclaration {
                declared_namespace,
                confined_namespace,
                unauthorized_principal_count,
            } => {
                write!(
                    f,
                    "credential_store_substitute_setup: confined scope namespace '{confined_namespace}' exceeds declared '{declared_namespace}' ({unauthorized_principal_count} unauthorized principals)"
                )
            }
            Self::IdempotencyStoreIdentifierDisagreement {
                requested_identifier,
                declared_identifier,
            } => {
                write!(
                    f,
                    "credential_store_substitute_setup: backing store identifier disagreement requested={} declared={}",
                    requested_identifier.name(),
                    declared_identifier.name()
                )
            }
            Self::MissingRequiredIdempotencyStoreOperation { missing_operation } => {
                write!(
                    f,
                    "credential_store_substitute_setup: missing required backing idempotency-store operation {}",
                    missing_operation.name()
                )
            }
            Self::IdempotencyStoreAcceptance(source) => {
                write!(
                    f,
                    "credential_store_substitute_setup: backing idempotency-store acceptance refused ({source})"
                )
            }
        }
    }
}

impl Error for CredentialStoreSubstituteSetupError {
    fn source(&self) -> Option<ErasedErrorSourceRef<'_>> {
        match self {
            Self::IdempotencyStoreAcceptance(source) => Some(source.as_ref()),
            Self::ZeroInitialTimestamp
            | Self::InvalidMasterSealKeyForm { .. }
            | Self::AllZeroMasterSealKeyMaterial
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::ConfinedScopeExceedsDeclaration { .. }
            | Self::IdempotencyStoreIdentifierDisagreement { .. }
            | Self::MissingRequiredIdempotencyStoreOperation { .. } => None,
        }
    }
}

impl Display for CredentialStoreSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HolderScopeWideningForbidden {
                active_namespace,
                requested_namespace,
                unauthorized_principal_count,
            } => {
                write!(
                    f,
                    "credential_store_substitute_control: holder scope widening forbidden active='{active_namespace}' requested='{requested_namespace}' unauthorized_principals={unauthorized_principal_count}"
                )
            }
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => {
                write!(
                    f,
                    "credential_store_substitute_control: virtual clock overflow current={current_unix_millis} delta={delta_millis}"
                )
            }
            Self::BackingStoreClock(source) => {
                write!(
                    f,
                    "credential_store_substitute_control: backing idempotency store clock failed ({source})"
                )
            }
        }
    }
}

impl Error for CredentialStoreSubstituteControlError {
    fn source(&self) -> Option<ErasedErrorSourceRef<'_>> {
        match self {
            Self::BackingStoreClock(source) => Some(source),
            Self::HolderScopeWideningForbidden { .. } | Self::VirtualClockOverflow { .. } => None,
        }
    }
}

impl Debug for CredentialStorePortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStorePortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis)
            .field(
                "keystore_master_seal_key_form",
                &self.keystore_master_seal_key.form_descriptor(),
            )
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_params.identifier.name(),
            )
            .field(
                "outcome_record_version",
                &self.outcome_record_version.name(),
            )
            .field("confined_holder_scope", &self.confined_holder_scope)
            .finish()
    }
}

impl Debug for CredentialStoreSubstituteFromFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreSubstituteFromFactoryParams")
            .field("factory", &self.factory)
            .field("initial_state", &self.initial_state.name())
            .field("initial_unix_millis", &self.initial_unix_millis.get())
            .finish()
    }
}

impl Debug for CredentialStorePortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = lock_state(&self.shared_state);
        f.debug_struct("CredentialStorePortSubstitute")
            .field("declaration", &self.declaration)
            .field("confined_holder_scope", &self.confined_holder_scope)
            .field(
                "keystore_master_seal_key_form",
                &self.keystore_master_seal_key.form_descriptor(),
            )
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_params.identifier.name(),
            )
            .field(
                "outcome_record_version",
                &self.outcome_record_version.name(),
            )
            .field("active_state", &guard.active_state.name())
            .field("current_unix_millis", &guard.current_unix_millis)
            .field("active_sealed_key_count", &guard.active_sealed_key_count)
            .field("erased_sealed_key_count", &guard.erased_sealed_key_count)
            .finish()
    }
}

impl Debug for PreparedCredentialStoreContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCredentialStoreContractSubject")
            .field("declaration", &self.declaration)
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_params.identifier.name(),
            )
            .field(
                "outcome_record_version",
                &self.outcome_record_version.name(),
            )
            .field("current_unix_millis", &self.current_unix_millis)
            .field(
                "pre_seeded_active_slot_count",
                &self.pre_seeded_active_slots.len(),
            )
            .finish()
    }
}

impl Debug for CredentialStoreSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreSubstituteSubjectFactoryConstructorParams")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .field(
                "keystore_master_seal_key_form",
                &self.keystore_master_seal_key.form_descriptor(),
            )
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_params.identifier.name(),
            )
            .field(
                "outcome_record_version",
                &self.outcome_record_version.name(),
            )
            .finish()
    }
}

impl Debug for CredentialStoreSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreSubstituteSubjectFactory")
            .field("declaration", &self.declaration)
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis.get(),
            )
            .field(
                "keystore_master_seal_key_form",
                &self.keystore_master_seal_key.form_descriptor(),
            )
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_params.identifier.name(),
            )
            .field(
                "outcome_record_version",
                &self.outcome_record_version.name(),
            )
            .finish()
    }
}

impl Debug for CredentialStorePortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStorePortContractRunnerDeps")
            .field(
                "subject_factory",
                &"<dyn ICredentialStorePortContractSubjectFactory>",
            )
            .finish()
    }
}
