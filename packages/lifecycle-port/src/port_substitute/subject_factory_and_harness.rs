//! [`LifecycleSubstituteSubjectFactory`], [`ILifecyclePortContractSubjectFactory`], [`ILifecyclePortContractClock`], and [`ILifecyclePortContractFaultInjector`] implementations for [`super`].

use std::num::NonZeroU64;
use std::sync::Arc;

use idempotency_store_port::declaration::IdempotencyStorePlanParams;
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteSubjectFactory;

use crate::declaration::LifecycleMemberDeclaration;
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::reconcile::LifecycleFingerprintCheck;

use super::identifiers_and_errors::lock_state;
use super::interface_contract::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    AdvanceLifecycleContractClockReturn, ApplyLifecycleContractFaultParams,
    ApplyLifecycleContractFaultPayload, ApplyLifecycleContractFaultReturn,
    ILifecyclePortContractClock, ILifecyclePortContractFaultInjector,
    ILifecyclePortContractSubjectFactory, LifecycleContractFaultApplied,
    LifecycleSubstituteSubjectFactory, LifecycleSubstituteSubjectFactoryConstructorParams,
    PrepareLifecycleContractSubjectParams, PrepareLifecycleContractSubjectPayload,
    PrepareLifecycleContractSubjectReturn, PreparedLifecyclePortContractSubject,
};
use super::interface_errors::{
    LifecycleSubstituteControlError, LifecycleSubstituteMemberError,
    LifecycleSubstituteSubjectFactoryTryNewReturn,
};
use super::interface_identifiers_and_errors::{
    LifecyclePortContractFaultMode, LifecycleSubstituteState,
};
use super::interface_substitute::{
    AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
    LifecyclePortSubstitute, LifecycleSubstituteFromFactoryParams,
    SpawnLifecyclePeerInstanceParams, SpawnLifecyclePeerInstancePayload,
};
use super::setup_and_control::{validate_deadline_and_fingerprint, validate_store_composition};

impl LifecycleSubstituteSubjectFactory {
    /// Validates deadline ceiling, fingerprint bounds, and backing store plan composition and seals a reusable subject factory.
    pub fn try_new(
        params: LifecycleSubstituteSubjectFactoryConstructorParams,
    ) -> LifecycleSubstituteSubjectFactoryTryNewReturn {
        validate_deadline_and_fingerprint(
            params.configured_deadline_millis,
            &params.fingerprint_check,
        )?;
        validate_store_composition(
            params.store_factory.declaration(),
            &params.store_plan_params,
        )?;
        Ok(Self {
            declaration: params.declaration,
            store_factory: params.store_factory,
            store_plan_params: params.store_plan_params,
            configured_deadline_millis: params.configured_deadline_millis,
            fingerprint_check: params.fingerprint_check,
        })
    }

    /// Borrows the static [`LifecycleMemberDeclaration`] shared across prepared subjects.
    #[must_use]
    pub const fn declaration(&self) -> &LifecycleMemberDeclaration {
        &self.declaration
    }

    /// Borrows the backing [`IdempotencyStoreSubstituteSubjectFactory`].
    #[must_use]
    pub const fn store_factory(&self) -> &IdempotencyStoreSubstituteSubjectFactory {
        &self.store_factory
    }

    /// Borrows the validated holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn store_plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.store_plan_params
    }

    /// Returns the configured supervisor IPC deadline ceiling in milliseconds.
    #[must_use]
    pub const fn configured_deadline_millis(&self) -> u64 {
        self.configured_deadline_millis
    }

    /// Borrows the validated [`LifecycleFingerprintCheck`] parameters.
    #[must_use]
    pub const fn fingerprint_check(&self) -> &LifecycleFingerprintCheck {
        &self.fingerprint_check
    }

    /// Projects the default nonzero initial virtual-clock Unix timestamp in milliseconds from `store_factory`.
    #[must_use]
    pub const fn default_initial_nonzero_unix_millis(&self) -> NonZeroU64 {
        self.store_factory.default_initial_nonzero_unix_millis()
    }
}

impl ILifecyclePortContractSubjectFactory for LifecycleSubstituteSubjectFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        _payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        let Some(initial_unix_millis) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Command,
                        },
                        unconsumed_authorization: None,
                    },
                },
            )));
        };
        let primary =
            LifecyclePortSubstitute::from_subject_factory(LifecycleSubstituteFromFactoryParams {
                factory: self.clone(),
                initial_state: LifecycleSubstituteState::Healthy,
                initial_unix_millis,
            });
        let competing = primary
            .spawn_peer_instance(
                SpawnLifecyclePeerInstanceParams,
                SpawnLifecyclePeerInstancePayload,
            )
            .map_err(|control_err| {
                Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                        member_source: Box::new(control_err),
                        unconsumed_authorization: None,
                    },
                }))
            })?;
        let shared_handle = Arc::new(primary.clone());
        let shared_clone = Arc::clone(&shared_handle);
        let clock_clone = Arc::clone(&shared_handle);
        let shared_port: crate::reconcile::SharedLifecyclePort = shared_clone;
        let clock_driver: super::interface_contract::SharedLifecyclePortContractClock = clock_clone;
        let fault_injector: super::interface_contract::SharedLifecyclePortContractFaultInjector =
            shared_handle;
        Ok(PreparedLifecyclePortContractSubject {
            declaration: primary.declaration.clone(),
            call_port: Box::new(primary.clone()),
            shared_port,
            competing_port: Box::new(competing),
            idempotency_store: primary.idempotency_store.clone(),
            store_call_params: primary.store_call_params.clone(),
            fingerprint_check: primary.fingerprint_check.clone(),
            current_unix_millis: initial_unix_millis.get(),
            clock_driver,
            fault_injector: Some(fault_injector),
        })
    }
}

impl ILifecyclePortContractClock for LifecyclePortSubstitute {
    fn advance_subject_clock(
        &self,
        params: AdvanceLifecycleContractClockParams,
        _payload: AdvanceLifecycleContractClockPayload,
    ) -> AdvanceLifecycleContractClockReturn {
        match self.advance_virtual_clock(
            AdvanceLifecycleSubstituteClockParams {
                delta_millis: params.delta_millis,
            },
            AdvanceLifecycleSubstituteClockPayload,
        ) {
            Ok(advanced) => Ok(advanced.current_unix_millis),
            Err(LifecycleSubstituteControlError::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            }) => Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                        member_source: Box::new(
                            LifecycleSubstituteMemberError::DeadlineArithmeticOverflow {
                                current_unix_millis,
                                duration_millis: delta_millis,
                            },
                        ),
                        unconsumed_authorization: None,
                    },
                },
            ))),
            Err(
                control_err @ (LifecycleSubstituteControlError::InstanceSequenceExhausted {
                    ..
                }
                | LifecycleSubstituteControlError::PrincipalFormDisagreesWithUnitKey {
                    ..
                }
                | LifecycleSubstituteControlError::ZeroSeedTimestamp
                | LifecycleSubstituteControlError::InstalledSeedMissingBinaryRoot {
                    ..
                }
                | LifecycleSubstituteControlError::UninstalledSeedCarriesBinaryRoot
                | LifecycleSubstituteControlError::InvalidSeedLockExpiry { .. }),
            ) => Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                        member_source: Box::new(control_err),
                        unconsumed_authorization: None,
                    },
                },
            ))),
        }
    }
}

impl ILifecyclePortContractFaultInjector for LifecyclePortSubstitute {
    fn apply_subject_fault(
        &self,
        params: ApplyLifecycleContractFaultParams,
        payload: ApplyLifecycleContractFaultPayload,
    ) -> ApplyLifecycleContractFaultReturn {
        let mut guard = lock_state(&self.shared_state);
        match params.fault_mode {
            LifecyclePortContractFaultMode::Normal => {
                guard.active_state = LifecycleSubstituteState::Healthy;
                guard.wedged_fault_unit = None;
                guard.wedged_all_daemon_units = false;
            }
            LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody => {
                guard.active_state = LifecycleSubstituteState::PreCustodySupervisorUnavailable;
                guard.wedged_fault_unit = None;
                guard.wedged_all_daemon_units = false;
            }
            LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody => {
                guard.active_state = LifecycleSubstituteState::PreCustodyPrivilegeRefused;
                guard.wedged_fault_unit = None;
                guard.wedged_all_daemon_units = false;
            }
            LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect => {
                guard.active_state = LifecycleSubstituteState::StrictInstalledUnitPrerequisite;
                guard.wedged_fault_unit = None;
                guard.wedged_all_daemon_units = false;
            }
            LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect => {
                guard.active_state = LifecycleSubstituteState::PostCustodyCrashBeforeEffect;
                guard.wedged_fault_unit = None;
                guard.wedged_all_daemon_units = false;
            }
            LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle => {
                guard.active_state = LifecycleSubstituteState::PostEffectCrashBeforeSettle;
                guard.wedged_fault_unit = None;
                guard.wedged_all_daemon_units = false;
            }
            LifecyclePortContractFaultMode::VerificationFailedAfterSettle => {
                guard.active_state = LifecycleSubstituteState::SettledPostEffectVerificationFailed;
                guard.wedged_fault_unit = None;
                guard.wedged_all_daemon_units = false;
            }
            LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation => {
                guard.active_state = LifecycleSubstituteState::Healthy;
                match payload.target_unit {
                    Some(unit_key) => {
                        guard.wedged_fault_unit = Some(unit_key);
                        guard.wedged_all_daemon_units = false;
                    }
                    None => {
                        guard.wedged_fault_unit = None;
                        guard.wedged_all_daemon_units = true;
                    }
                }
            }
        }
        Ok(LifecycleContractFaultApplied {
            active_fault_mode: params.fault_mode,
        })
    }
}
