//! Setup validation, infallible factory construction, state/clock/lease/snapshot control methods, and subject-factory/clock trait implementations for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use idempotency_store_port::declaration::{MAX_LEASE_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS};
use subtle::ConstantTimeEq;

use crate::call::CasRegisteredMember;
use crate::declaration::{CasMemberDeclaration, CasOperationKind};
use crate::error::{CasError, CasPreEffectDisposition, CasPreEffectMemberErrorParams};
use crate::port::CasCommitVisibility;
use crate::reconcile::CasReconcileRegisteredMember;

use super::identifiers_and_errors::lock_state;
use super::interface::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload, AdvanceCasContractClockReturn,
    AdvanceCasSubstituteClockParams, AdvanceCasSubstituteClockPayload,
    AdvanceCasSubstituteClockReturn, CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
    CasPortContractSubjectScenario, CasPortSubstitute, CasPortSubstituteConstructorParams,
    CasPortSubstituteSnapshot, CasPortSubstituteTryNewReturn, CasSubstituteClockAdvanced,
    CasSubstituteControlError, CasSubstituteFromFactoryParams, CasSubstituteLeaseConfigured,
    CasSubstituteMemberError, CasSubstituteSetupError, CasSubstituteState,
    CasSubstituteStateTransitioned, CasSubstituteSubjectFactory,
    CasSubstituteSubjectFactoryConstructorParams, CasSubstituteSubjectFactoryTryNewReturn,
    ConfigureCasSubstituteLeaseParams, ConfigureCasSubstituteLeasePayload,
    ConfigureCasSubstituteLeaseReturn, ICasPortContractClock, ICasPortContractSubjectFactory,
    InspectCasSubstituteSnapshotParams, InspectCasSubstituteSnapshotPayload,
    PrepareCasPortContractSubjectParams, PrepareCasPortContractSubjectPayload,
    PrepareCasPortContractSubjectReturn, PreparedCasPortContractSubject,
    TransitionCasSubstituteStateParams, TransitionCasSubstituteStatePayload,
};
use super::interface_substitute::{CasStageKeyRecord, CasSubstituteInnerState};

fn validate_setup_inputs(
    initial_unix_millis: u64,
    lease_duration_millis: u64,
    fingerprint_key: &SecretWrapper,
) -> Result<NonZeroU64, CasSubstituteSetupError> {
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(CasSubstituteSetupError::ZeroInitialTimestamp);
    };
    if !(MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS).contains(&lease_duration_millis) {
        return Err(CasSubstituteSetupError::LeaseDurationOutOfBounds {
            requested_millis: lease_duration_millis,
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        });
    }
    let actual_form = fingerprint_key.form_descriptor();
    let expected_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
    };
    if actual_form != expected_form {
        return Err(CasSubstituteSetupError::InvalidFingerprintKeyForm { actual_form });
    }
    let non_zero_acc = fingerprint_key
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if bool::from(non_zero_acc.ct_eq(&0_u8)) {
        return Err(CasSubstituteSetupError::AllZeroFingerprintKeyMaterial);
    }
    Ok(nonzero_ts)
}

fn new_empty_inner_state(
    initial_state: CasSubstituteState,
    initial_unix_millis: u64,
    lease_duration_millis: u64,
) -> CasSubstituteInnerState {
    CasSubstituteInnerState {
        active_state: initial_state,
        current_unix_millis: initial_unix_millis,
        lease_duration_millis,
        last_issued_fencing_token: None,
        last_used_sequence: 0_u64,
        evicted_artifact_count: 0_u64,
        evicted_plaintext_bytes: 0_u64,
        hit_count: 0_u64,
        miss_count: 0_u64,
        cross_project_reuse_count: 0_u64,
        eviction_warnings: Vec::new(),
        artifacts: BTreeMap::new(),
        stage_keys: BTreeMap::new(),
    }
}

impl CasPortSubstitute {
    /// Validates `initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `lease_duration_millis` bounds, and a non-zero `32`-byte `DerivedKeyMaterial` fingerprint key, then initializes an empty stateful substitute.
    pub fn try_new(params: CasPortSubstituteConstructorParams) -> CasPortSubstituteTryNewReturn {
        let nonzero_ts = validate_setup_inputs(
            params.initial_unix_millis,
            params.lease_duration_millis,
            &params.fingerprint_key,
        )?;
        Ok(Self {
            declaration: params.declaration,
            fingerprint_key: params.fingerprint_key,
            shared_state: Arc::new(Mutex::new(new_empty_inner_state(
                params.initial_state,
                nonzero_ts.get(),
                params.lease_duration_millis,
            ))),
        })
    }

    /// Constructs a fresh stateful substitute infallibly from an already-validated [`CasSubstituteSubjectFactory`] and `NonZeroU64` timestamp.
    #[must_use]
    pub fn from_subject_factory(params: CasSubstituteFromFactoryParams) -> Self {
        Self {
            declaration: params.factory.declaration,
            fingerprint_key: params.factory.fingerprint_key,
            shared_state: Arc::new(Mutex::new(new_empty_inner_state(
                params.initial_state,
                params.initial_unix_millis.get(),
                params.factory.default_lease_duration_millis,
            ))),
        }
    }

    /// Transitions the explicit outer-edge refusal or operational state atomically under the single state mutex.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionCasSubstituteStateParams,
        _payload: TransitionCasSubstituteStatePayload,
    ) -> CasSubstituteStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        CasSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances the deterministic virtual clock by `params.delta_millis` via `u64::checked_add` without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceCasSubstituteClockParams,
        _payload: AdvanceCasSubstituteClockPayload,
    ) -> AdvanceCasSubstituteClockReturn {
        let mut guard = lock_state(&self.shared_state);
        let previous_unix_millis = guard.current_unix_millis;
        let Some(current_unix_millis) = previous_unix_millis.checked_add(params.delta_millis)
        else {
            return Err(CasSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: previous_unix_millis,
                delta_millis: params.delta_millis,
            });
        };
        guard.current_unix_millis = current_unix_millis;
        Ok(CasSubstituteClockAdvanced {
            previous_unix_millis,
            current_unix_millis,
        })
    }

    /// Updates the in-flight CAS lease duration within `[MIN_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS]` under the single state mutex.
    pub fn configure_lease_duration(
        &self,
        params: ConfigureCasSubstituteLeaseParams,
        _payload: ConfigureCasSubstituteLeasePayload,
    ) -> ConfigureCasSubstituteLeaseReturn {
        if !(MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS)
            .contains(&params.lease_duration_millis)
        {
            return Err(CasSubstituteControlError::LeaseDurationOutsideBounds {
                requested_millis: params.lease_duration_millis,
                min_millis: MIN_LEASE_DURATION_MILLIS,
                max_millis: MAX_LEASE_DURATION_MILLIS,
            });
        }
        let mut guard = lock_state(&self.shared_state);
        let previous_lease_duration_millis = guard.lease_duration_millis;
        guard.lease_duration_millis = params.lease_duration_millis;
        Ok(CasSubstituteLeaseConfigured {
            previous_lease_duration_millis,
            lease_duration_millis: params.lease_duration_millis,
        })
    }

    /// Projects a secret-free diagnostic snapshot of finalized/provisional artifacts, checked byte partitions, pins, counters, stage-key counts, and optional filtered root metadata.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectCasSubstituteSnapshotParams,
        _payload: InspectCasSubstituteSnapshotPayload,
    ) -> CasPortSubstituteSnapshot {
        let guard = lock_state(&self.shared_state);
        let mut finalized_artifact_count = 0_u64;
        let mut provisional_artifact_count = 0_u64;
        let mut retained_plaintext_bytes = 0_u64;
        let mut pinned_artifact_count = 0_u64;
        let mut pinned_plaintext_bytes = 0_u64;
        let mut unpinned_evictable_bytes = 0_u64;
        let mut active_project_pin_count = 0_u64;
        let mut cross_project_shared_artifact_count = 0_u64;

        for entry in guard.artifacts.values() {
            match entry.visibility {
                CasCommitVisibility::ServeableFinalized => {
                    finalized_artifact_count = finalized_artifact_count.saturating_add(1_u64);
                    retained_plaintext_bytes =
                        retained_plaintext_bytes.saturating_add(entry.tarball_byte_length);
                    let pin_count =
                        u64::try_from(entry.resolving_projects.len()).unwrap_or(u64::MAX);
                    if pin_count > 0 {
                        pinned_artifact_count = pinned_artifact_count.saturating_add(1_u64);
                        pinned_plaintext_bytes =
                            pinned_plaintext_bytes.saturating_add(entry.tarball_byte_length);
                        active_project_pin_count =
                            active_project_pin_count.saturating_add(pin_count);
                    } else {
                        unpinned_evictable_bytes =
                            unpinned_evictable_bytes.saturating_add(entry.tarball_byte_length);
                    }
                    if pin_count >= 2 {
                        cross_project_shared_artifact_count =
                            cross_project_shared_artifact_count.saturating_add(1_u64);
                    }
                }
                CasCommitVisibility::ProvisionalAwaitingFinalizer => {
                    provisional_artifact_count = provisional_artifact_count.saturating_add(1_u64);
                }
            }
        }

        let mut in_flight_stage_key_count = 0_usize;
        let mut settled_stage_key_count = 0_usize;
        for record in guard.stage_keys.values() {
            match record {
                CasStageKeyRecord::InFlight(in_flight) => {
                    if guard.current_unix_millis < in_flight.lease_expires_at_unix_millis {
                        in_flight_stage_key_count = in_flight_stage_key_count.saturating_add(1);
                    }
                }
                CasStageKeyRecord::Settled(_) => {
                    settled_stage_key_count = settled_stage_key_count.saturating_add(1);
                }
            }
        }

        let (filtered_root_visibility, filtered_root_resolving_projects) =
            match params.target_root_filter {
                Some(root) => match guard.artifacts.get(&root) {
                    Some(entry) => (Some(entry.visibility), entry.resolving_projects.clone()),
                    None => (None, BTreeSet::new()),
                },
                None => (None, BTreeSet::new()),
            };

        CasPortSubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state: guard.active_state,
            current_unix_millis: guard.current_unix_millis,
            lease_duration_millis: guard.lease_duration_millis,
            last_issued_fencing_token: guard.last_issued_fencing_token,
            finalized_artifact_count,
            provisional_artifact_count,
            retained_plaintext_bytes,
            pinned_artifact_count,
            pinned_plaintext_bytes,
            unpinned_evictable_bytes,
            active_project_pin_count,
            evicted_artifact_count: guard.evicted_artifact_count,
            evicted_plaintext_bytes: guard.evicted_plaintext_bytes,
            hit_count: guard.hit_count,
            miss_count: guard.miss_count,
            cross_project_shared_artifact_count,
            cross_project_reuse_count: guard.cross_project_reuse_count,
            in_flight_stage_key_count,
            settled_stage_key_count,
            filtered_root_visibility,
            filtered_root_resolving_projects,
        }
    }
}

impl CasSubstituteSubjectFactory {
    /// Validates `default_initial_unix_millis`, `default_lease_duration_millis`, and a non-zero `32`-byte `DerivedKeyMaterial` fingerprint key.
    pub fn try_new(
        params: CasSubstituteSubjectFactoryConstructorParams,
    ) -> CasSubstituteSubjectFactoryTryNewReturn {
        let nonzero_ts = validate_setup_inputs(
            params.default_initial_unix_millis,
            params.default_lease_duration_millis,
            &params.fingerprint_key,
        )?;
        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis: nonzero_ts,
            default_lease_duration_millis: params.default_lease_duration_millis,
            fingerprint_key: params.fingerprint_key,
        })
    }

    /// Borrows the validated [`CasMemberDeclaration`] shared across prepared subjects.
    #[must_use]
    pub const fn declaration(&self) -> &CasMemberDeclaration {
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

    /// Returns the default in-flight CAS lease window in milliseconds.
    #[must_use]
    pub const fn default_lease_duration_millis(&self) -> u64 {
        self.default_lease_duration_millis
    }

    /// Projects the fingerprint key's [`SecretFormDescriptor`] without exposing raw bytes.
    #[must_use]
    pub const fn fingerprint_key_form(&self) -> SecretFormDescriptor {
        self.fingerprint_key.form_descriptor()
    }
}

impl ICasPortContractSubjectFactory for CasSubstituteSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCasPortContractSubjectParams,
        _payload: PrepareCasPortContractSubjectPayload,
    ) -> PrepareCasPortContractSubjectReturn {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::InspectCachePolicy,
                    member: self.declaration.identifier(),
                    source: Box::new(CasSubstituteMemberError::DeadlineArithmeticOverflow {
                        current_unix_millis: params.initial_unix_millis,
                        lease_duration_millis: params.lease_duration_millis,
                    }),
                    unconsumed_single_use_ticket: None,
                },
            )));
        };
        if !(MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS)
            .contains(&params.lease_duration_millis)
        {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::InspectCachePolicy,
                    member: self.declaration.identifier(),
                    source: Box::new(CasSubstituteMemberError::DeadlineArithmeticOverflow {
                        current_unix_millis: params.initial_unix_millis,
                        lease_duration_millis: params.lease_duration_millis,
                    }),
                    unconsumed_single_use_ticket: None,
                },
            )));
        }
        let initial_state = match params.scenario {
            CasPortContractSubjectScenario::Healthy => CasSubstituteState::Healthy,
            CasPortContractSubjectScenario::SymlinkContaminatedStaging => {
                CasSubstituteState::SymlinkEntryDetected
            }
        };
        let substitute = CasPortSubstitute::from_subject_factory(CasSubstituteFromFactoryParams {
            factory: self.clone(),
            initial_state,
            initial_unix_millis: nonzero_ts,
        });
        if substitute
            .configure_lease_duration(
                ConfigureCasSubstituteLeaseParams {
                    lease_duration_millis: params.lease_duration_millis,
                },
                ConfigureCasSubstituteLeasePayload,
            )
            .is_err()
        {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::InspectCachePolicy,
                    member: self.declaration.identifier(),
                    source: Box::new(CasSubstituteMemberError::DeadlineArithmeticOverflow {
                        current_unix_millis: params.initial_unix_millis,
                        lease_duration_millis: params.lease_duration_millis,
                    }),
                    unconsumed_single_use_ticket: None,
                },
            )));
        }
        let call_member = CasRegisteredMember {
            declaration: self.declaration.clone(),
            port: Box::new(substitute.clone()),
        };
        let reconcile_member = CasReconcileRegisteredMember {
            declaration: self.declaration.clone(),
            port: Arc::new(substitute.clone()),
        };
        Ok(PreparedCasPortContractSubject {
            call_member,
            reconcile_member,
            current_unix_millis: nonzero_ts.get(),
            clock_driver: Arc::new(substitute),
        })
    }
}

impl ICasPortContractClock for CasPortSubstitute {
    fn advance_subject_clock(
        &self,
        params: AdvanceCasContractClockParams,
        _payload: AdvanceCasContractClockPayload,
    ) -> AdvanceCasContractClockReturn {
        match self.advance_virtual_clock(
            AdvanceCasSubstituteClockParams {
                delta_millis: params.delta_millis,
            },
            AdvanceCasSubstituteClockPayload,
        ) {
            Ok(advanced) => Ok(advanced.current_unix_millis),
            Err(CasSubstituteControlError::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            }) => Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation: CasOperationKind::InspectCachePolicy,
                    member: self.declaration.identifier(),
                    source: Box::new(CasSubstituteMemberError::DeadlineArithmeticOverflow {
                        current_unix_millis,
                        lease_duration_millis: delta_millis,
                    }),
                    unconsumed_single_use_ticket: None,
                },
            ))),
            Err(CasSubstituteControlError::LeaseDurationOutsideBounds {
                requested_millis, ..
            }) => Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation: CasOperationKind::InspectCachePolicy,
                    member: self.declaration.identifier(),
                    source: Box::new(CasSubstituteMemberError::DeadlineArithmeticOverflow {
                        current_unix_millis: 0,
                        lease_duration_millis: requested_millis,
                    }),
                    unconsumed_single_use_ticket: None,
                },
            ))),
        }
    }
}
