//! Setup validation, infallible factory construction, state transitions, virtual clock control, snapshot inspection, and subject-factory/controller implementations for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::MAX_DIGEST_KEY_BYTE_LENGTH;
use idempotency_store_port::declaration::RetentionAndLeasePolicy;

use crate::declaration::{
    DegradedDependencyKind, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, OperatorEscalationMemberDeclaration,
    OperatorRecoveryAction,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};
use crate::reconcile::EscalationDigestKeyMaterial;

use super::identifiers_and_errors::lock_state;
use super::interface::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    AdvanceEscalationSubstituteClockReturn, AdvanceSubjectClockReturn,
    EscalationSubstituteClockAdvanced, EscalationSubstituteFromFactoryParams,
    EscalationSubstituteStateTransitioned, IOperatorEscalationPortContractController,
    IOperatorEscalationPortContractSubjectFactory, InspectEscalationSubstituteParams,
    InspectEscalationSubstitutePayload, OperatorEscalationPortSubstitute,
    OperatorEscalationPortSubstituteConstructorParams,
    OperatorEscalationPortSubstituteTryNewReturn, OperatorEscalationSubstituteControlError,
    OperatorEscalationSubstituteMemberError, OperatorEscalationSubstituteSetupError,
    OperatorEscalationSubstituteSnapshot, OperatorEscalationSubstituteState,
    OperatorEscalationSubstituteSubjectFactory,
    OperatorEscalationSubstituteSubjectFactoryConstructorParams,
    OperatorEscalationSubstituteSubjectFactoryTryNewReturn,
    PrepareEscalationPortContractSubjectFuture, PrepareEscalationPortContractSubjectParams,
    PrepareEscalationPortContractSubjectPayload, PreparedEscalationPortContractSubject,
    TransitionEscalationSubstituteStateParams, TransitionEscalationSubstituteStatePayload,
    TransitionSubjectStateReturn,
};
use super::interface_substitute::{StoredEscalationEntry, SubstituteEscalationState};

fn validate_setup_inputs(
    initial_unix_millis: u64,
    digest_witness: &EscalationDigestKeyMaterial,
) -> Result<NonZeroU64, OperatorEscalationSubstituteSetupError> {
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(OperatorEscalationSubstituteSetupError::ZeroInitialTimestamp);
    };
    let non_zero_acc = digest_witness
        .key_secret
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if non_zero_acc == 0_u8 {
        return Err(OperatorEscalationSubstituteSetupError::AllZeroDigestSecretMaterial);
    }
    if digest_witness.digest_key.is_empty() {
        return Err(OperatorEscalationSubstituteSetupError::EmptyDigestKey);
    }
    if digest_witness.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH {
        return Err(
            OperatorEscalationSubstituteSetupError::DigestKeyExceedsMaximum {
                actual_bytes: digest_witness.digest_key.len(),
                max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        );
    }
    if digest_witness.transcript_context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(
            OperatorEscalationSubstituteSetupError::TranscriptContextExceedsMaximum {
                actual_bytes: digest_witness.transcript_context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
        );
    }
    Ok(nonzero_ts)
}

fn new_empty_state(
    initial_state: OperatorEscalationSubstituteState,
    initial_unix_millis: u64,
) -> SubstituteEscalationState {
    SubstituteEscalationState {
        active_state: initial_state,
        current_unix_millis: initial_unix_millis,
        last_issued_fencing_token: None,
        entries: BTreeMap::new(),
    }
}

impl OperatorEscalationPortSubstitute {
    /// Validates `initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `digest_witness` secret/key/context bounds, then initializes an empty stateful substitute.
    pub fn try_new(
        params: OperatorEscalationPortSubstituteConstructorParams,
    ) -> OperatorEscalationPortSubstituteTryNewReturn {
        let nonzero_ts = validate_setup_inputs(params.initial_unix_millis, &params.digest_witness)?;
        Ok(Self {
            declaration: params.declaration,
            timing_policy: params.timing_policy,
            digest_witness: params.digest_witness,
            degraded_dependency: params.degraded_dependency,
            recovery_action: params.recovery_action,
            shared_state: Arc::new(Mutex::new(new_empty_state(
                params.initial_state,
                nonzero_ts.get(),
            ))),
        })
    }

    /// Constructs a fresh stateful substitute infallibly from an already-validated [`OperatorEscalationSubstituteSubjectFactory`] and `NonZeroU64` timestamp.
    #[must_use]
    pub fn from_subject_factory(params: EscalationSubstituteFromFactoryParams) -> Self {
        let declaration = params
            .declaration_override
            .unwrap_or_else(|| params.factory.declaration().clone());
        Self {
            declaration,
            timing_policy: params.factory.timing_policy(),
            digest_witness: params.factory.digest_witness().clone(),
            degraded_dependency: params.factory.degraded_dependency(),
            recovery_action: params.factory.recovery_action(),
            shared_state: Arc::new(Mutex::new(new_empty_state(
                params.initial_state,
                params.initial_unix_millis.get(),
            ))),
        }
    }

    /// Transitions the explicit outer-edge refusal or healthy operational state atomically under the single state mutex.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionEscalationSubstituteStateParams,
        _payload: TransitionEscalationSubstituteStatePayload,
    ) -> EscalationSubstituteStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        EscalationSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances the deterministic virtual clock by `params.delta_millis` via `u64::checked_add` without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceEscalationSubstituteClockParams,
        _payload: AdvanceEscalationSubstituteClockPayload,
    ) -> AdvanceEscalationSubstituteClockReturn {
        let mut guard = lock_state(&self.shared_state);
        let previous_unix_millis = guard.current_unix_millis;
        let Some(current_unix_millis) = previous_unix_millis.checked_add(params.delta_millis)
        else {
            return Err(
                OperatorEscalationSubstituteControlError::VirtualClockOverflow {
                    current_unix_millis: previous_unix_millis,
                    delta_millis: params.delta_millis,
                },
            );
        };
        guard.current_unix_millis = current_unix_millis;
        Ok(EscalationSubstituteClockAdvanced {
            previous_unix_millis,
            current_unix_millis,
        })
    }

    /// Projects a deterministic secret-free diagnostic snapshot filtered by optional incident kind and protocol profile.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectEscalationSubstituteParams,
        _payload: InspectEscalationSubstitutePayload,
    ) -> OperatorEscalationSubstituteSnapshot {
        let guard = lock_state(&self.shared_state);
        let mut in_flight_lease_count: usize = 0;
        let mut settled_observed_failure_count: usize = 0;
        let mut recorded_incidents = BTreeMap::new();
        for (key, entry) in &guard.entries {
            match entry {
                StoredEscalationEntry::InFlight(_) => {
                    in_flight_lease_count = in_flight_lease_count.saturating_add(1);
                }
                StoredEscalationEntry::ObservedFailure(_) => {
                    settled_observed_failure_count =
                        settled_observed_failure_count.saturating_add(1);
                }
                StoredEscalationEntry::Recorded(incident) => {
                    let kind_matches = params
                        .incident_kind_filter
                        .is_none_or(|kind| incident.alert_form.incident_kind() == kind);
                    let profile_matches = params
                        .protocol_profile_filter
                        .is_none_or(|profile| incident.alert_form.protocol_profile() == profile);
                    if kind_matches && profile_matches {
                        let _ = recorded_incidents.insert(*key, (**incident).clone());
                    }
                }
            }
        }
        OperatorEscalationSubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state: guard.active_state,
            current_unix_millis: guard.current_unix_millis,
            lease_duration_millis: self.timing_policy.lease_duration_millis(),
            last_issued_fencing_token: guard.last_issued_fencing_token,
            in_flight_lease_count,
            settled_observed_failure_count,
            recorded_incidents,
        }
    }
}

impl OperatorEscalationSubstituteSubjectFactory {
    /// Validates `default_initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `digest_witness` bounds.
    pub fn try_new(
        params: OperatorEscalationSubstituteSubjectFactoryConstructorParams,
    ) -> OperatorEscalationSubstituteSubjectFactoryTryNewReturn {
        let nonzero_ts =
            validate_setup_inputs(params.default_initial_unix_millis, &params.digest_witness)?;
        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis: nonzero_ts,
            timing_policy: params.timing_policy,
            digest_witness: params.digest_witness,
            degraded_dependency: params.degraded_dependency,
            recovery_action: params.recovery_action,
        })
    }

    /// Borrows the default validated [`OperatorEscalationMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &OperatorEscalationMemberDeclaration {
        &self.declaration
    }

    /// Returns the default initial virtual-clock Unix timestamp in milliseconds (`>= 1`).
    #[must_use]
    pub const fn default_initial_unix_millis(&self) -> u64 {
        self.default_initial_unix_millis.get()
    }

    /// Returns the default initial virtual-clock timestamp as [`NonZeroU64`].
    #[must_use]
    pub const fn default_initial_nonzero_unix_millis(&self) -> NonZeroU64 {
        self.default_initial_unix_millis
    }

    /// Returns the validated [`RetentionAndLeasePolicy`].
    #[must_use]
    pub const fn timing_policy(&self) -> RetentionAndLeasePolicy {
        self.timing_policy
    }

    /// Borrows the validated [`EscalationDigestKeyMaterial`].
    #[must_use]
    pub const fn digest_witness(&self) -> &EscalationDigestKeyMaterial {
        &self.digest_witness
    }

    /// Returns the configured [`DegradedDependencyKind`].
    #[must_use]
    pub const fn degraded_dependency(&self) -> DegradedDependencyKind {
        self.degraded_dependency
    }

    /// Returns the configured [`OperatorRecoveryAction`].
    #[must_use]
    pub const fn recovery_action(&self) -> OperatorRecoveryAction {
        self.recovery_action
    }
}

impl IOperatorEscalationPortContractSubjectFactory for OperatorEscalationSubstituteSubjectFactory {
    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareEscalationPortContractSubjectParams,
        _payload: PrepareEscalationPortContractSubjectPayload,
    ) -> PrepareEscalationPortContractSubjectFuture<'a> {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            let err = OperatorEscalationError::new(OperatorEscalationErrorParams {
                failure: OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::ValueRefusal,
                    source: Box::new(OperatorEscalationSubstituteSetupError::ZeroInitialTimestamp),
                    member_identifier: Some(self.declaration.identifier()),
                },
                degraded_dependency: self.degraded_dependency,
                recovery_action: self.recovery_action,
                idempotency_key: None,
                escalated_capability: None,
            });
            return Box::pin(std::future::ready(Err(err)));
        };
        let declaration = params
            .declaration_override
            .clone()
            .unwrap_or_else(|| self.declaration.clone());
        let substitute = OperatorEscalationPortSubstitute::from_subject_factory(
            EscalationSubstituteFromFactoryParams {
                factory: self.clone(),
                declaration_override: params.declaration_override,
                initial_state: OperatorEscalationSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
            },
        );
        let shared = Arc::new(substitute);
        let shared_for_port = Arc::clone(&shared);
        let port: crate::call::OperatorEscalationPortHandle = shared_for_port;
        let fault_controller: super::interface::SharedOperatorEscalationPortContractController =
            shared;
        Box::pin(std::future::ready(Ok(
            PreparedEscalationPortContractSubject {
                declaration,
                port,
                digest_witness: self.digest_witness.clone(),
                timing_policy: self.timing_policy,
                current_unix_millis: nonzero_ts.get(),
                fault_controller: Some(fault_controller),
            },
        )))
    }
}

impl IOperatorEscalationPortContractController for OperatorEscalationPortSubstitute {
    fn transition_subject_state(
        &self,
        params: TransitionEscalationSubstituteStateParams,
        payload: TransitionEscalationSubstituteStatePayload,
    ) -> TransitionSubjectStateReturn {
        Ok(self.transition_service_state(params, payload))
    }

    fn advance_subject_clock(
        &self,
        params: AdvanceEscalationSubstituteClockParams,
        payload: AdvanceEscalationSubstituteClockPayload,
    ) -> AdvanceSubjectClockReturn {
        match self.advance_virtual_clock(params, payload) {
            Ok(advanced) => Ok(advanced.current_unix_millis),
            Err(OperatorEscalationSubstituteControlError::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            }) => Err(Box::new(OperatorEscalationError::new(
                OperatorEscalationErrorParams {
                    failure: OperatorEscalationTypedFailure::MemberSource {
                        disposition: OperatorEscalationDisposition::PreEffectFailure,
                        source: Box::new(
                            OperatorEscalationSubstituteMemberError::LeaseDeadlineArithmeticOverflow {
                                granted_at_unix_millis: current_unix_millis,
                                lease_duration_millis: delta_millis,
                            },
                        ),
                        member_identifier: Some(self.declaration.identifier()),
                    },
                    degraded_dependency: self.degraded_dependency,
                    recovery_action: self.recovery_action,
                    idempotency_key: None,
                    escalated_capability: None,
                },
            ))),
        }
    }
}
