//! Deterministic port-contract subject factory [`IpcOperatorEscalationAdapterSubjectFactory`] and lockstep fault/clock controller [`IpcOperatorEscalationAdapterFaultController`] for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm, MAX_REPRESENTABLE_CLOCK_MILLIS,
};
use clock_port::port_substitute::{
    AdvanceSubstituteClockParams as ClockAdvanceParams, ClockPortSubstitute,
    ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
    DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams as StoreAdvanceParams, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, OperatorEscalationIdentifier, OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};
use operator_escalation_port::port_substitute::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    AdvanceSubjectClockReturn, EscalationSubstituteStateTransitioned,
    IOperatorEscalationPortContractController, IOperatorEscalationPortContractSubjectFactory,
    PrepareEscalationPortContractSubjectFuture, PrepareEscalationPortContractSubjectParams,
    PrepareEscalationPortContractSubjectPayload, PreparedEscalationPortContractSubject,
    TransitionEscalationSubstituteStateParams, TransitionEscalationSubstituteStatePayload,
    TransitionSubjectStateReturn,
};
use operator_escalation_port::reconcile::{
    EscalationDigestKeyMaterialOverrides, build_escalation_digest_key_material,
};

use crate::declaration::{
    IpcOperatorEscalationDeclarationOverrides, build_ipc_operator_escalation_declaration,
};
use crate::error::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationError,
    IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorParams, IpcTransportFailureKind,
    IpcTransportPhase,
};
use crate::settings::{
    IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
};

use super::interface::{
    IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterConstructorParams,
};
use super::mock_sink::LocalIpcEscalationSinkFixture;

/// Closed setup/control error wrapped inside [`OperatorEscalationError`] when [`IpcOperatorEscalationAdapterSubjectFactory`] refuses an out-of-bounds timestamp or fixture start failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SubjectPreparationLocalError {
    pub(super) detail: String,
}

impl fmt::Display for SubjectPreparationLocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SubjectPreparationLocalError {}

/// Fault and virtual-clock controller advancing `ClockPortSubstitute`, `IdempotencyStorePortSubstitute`, and the local IPC sink fixture in lockstep while owning the sink fixture lifecycle (`XA-03`, `XA-04`, `RO-05`).
pub struct IpcOperatorEscalationAdapterFaultController {
    sink: LocalIpcEscalationSinkFixture,
    clock: ClockPortSubstitute,
    store: Arc<IdempotencyStorePortSubstitute>,
}

impl fmt::Debug for IpcOperatorEscalationAdapterFaultController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcOperatorEscalationAdapterFaultController")
            .field("transport", &self.sink.endpoint().transport())
            .field("clock_snapshot", &self.clock.snapshot())
            .finish_non_exhaustive()
    }
}

impl IOperatorEscalationPortContractController for IpcOperatorEscalationAdapterFaultController {
    fn transition_subject_state(
        &self,
        params: TransitionEscalationSubstituteStateParams,
        payload: TransitionEscalationSubstituteStatePayload,
    ) -> TransitionSubjectStateReturn {
        let TransitionEscalationSubstituteStatePayload = payload;
        let previous_state = self.sink.transition_state(params.target_state);
        Ok(EscalationSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        })
    }

    fn advance_subject_clock(
        &self,
        params: AdvanceEscalationSubstituteClockParams,
        payload: AdvanceEscalationSubstituteClockPayload,
    ) -> AdvanceSubjectClockReturn {
        let AdvanceEscalationSubstituteClockPayload = payload;
        let snapshot = self.clock.snapshot();
        let next_wall = snapshot
            .current_wall_unix_millis
            .checked_add(params.delta_millis)
            .filter(|&sum| sum <= MAX_REPRESENTABLE_CLOCK_MILLIS);
        let next_mono = snapshot
            .current_monotonic_millis
            .checked_add(params.delta_millis)
            .filter(|&sum| sum <= MAX_REPRESENTABLE_CLOCK_MILLIS);
        let (Some(updated_wall), Some(_updated_mono)) = (next_wall, next_mono) else {
            return Err(Box::new(OperatorEscalationError::new(
                OperatorEscalationErrorParams {
                    failure: OperatorEscalationTypedFailure::MemberSource {
                        disposition: OperatorEscalationDisposition::PreEffectFailure,
                        source: Box::new(SubjectPreparationLocalError {
                            detail: format!(
                                "virtual_clock_advance_out_of_bounds delta_millis={}",
                                params.delta_millis
                            ),
                        }),
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    },
                    degraded_dependency: DegradedDependencyKind::OsServiceManager,
                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                    idempotency_key: None,
                    escalated_capability: None,
                },
            )));
        };

        self.clock
            .advance_clock(ClockAdvanceParams {
                wall_delta_millis: params.delta_millis,
                monotonic_delta_millis: params.delta_millis,
            })
            .map_err(|err| {
                Box::new(OperatorEscalationError::new(
                    OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::MemberSource {
                            disposition: OperatorEscalationDisposition::PreEffectFailure,
                            source: Box::new(err),
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::OsServiceManager,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: None,
                        escalated_capability: None,
                    },
                ))
            })?;

        self.store
            .advance_virtual_clock(
                StoreAdvanceParams {
                    delta_millis: params.delta_millis,
                },
                idempotency_store_port::port_substitute::AdvanceSubstituteClockPayload,
            )
            .map_err(|err| {
                Box::new(OperatorEscalationError::new(
                    OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::MemberSource {
                            disposition: OperatorEscalationDisposition::PreEffectFailure,
                            source: Box::new(err),
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::DurableStore,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: None,
                        escalated_capability: None,
                    },
                ))
            })?;

        self.sink.set_virtual_clock_unix_millis(updated_wall);
        Ok(updated_wall)
    }
}

/// Deterministic subject factory preparing isolated real [`IpcOperatorEscalationAdapter`] subjects over ephemeral local OS IPC sinks for [`operator_escalation_port::port_substitute::run_operator_escalation_port_contract`] (`XA-03`, `XA-04`, `RO-05`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationAdapterSubjectFactory;

impl IOperatorEscalationPortContractSubjectFactory for IpcOperatorEscalationAdapterSubjectFactory {
    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareEscalationPortContractSubjectParams,
        payload: PrepareEscalationPortContractSubjectPayload,
    ) -> PrepareEscalationPortContractSubjectFuture<'a> {
        let PrepareEscalationPortContractSubjectPayload = payload;
        Box::pin(async move {
            if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS
                || params.initial_unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS
            {
                return Err(OperatorEscalationError::new(
                    OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::MemberSource {
                            disposition: OperatorEscalationDisposition::ValueRefusal,
                            source: Box::new(SubjectPreparationLocalError {
                                detail: format!(
                                    "invalid_initial_unix_millis={}",
                                    params.initial_unix_millis
                                ),
                            }),
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::OsServiceManager,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: None,
                        escalated_capability: None,
                    },
                ));
            }

            let canonical =
                crate::declaration::IpcOperatorEscalationDeclaration::canonical_member_declaration(
                );
            if let Some(ref override_decl) = params.declaration_override {
                if override_decl.identifier() != OperatorEscalationIdentifier::Ipc {
                    return Err(setup_value_refusal(
                        super::interface::IpcOperatorEscalationAdapterSetupError::OverrideMemberIdentifierMismatch {
                            actual_identifier: override_decl.identifier(),
                        },
                    ));
                }
                if override_decl.declared_inner_dependencies()
                    != canonical.declared_inner_dependencies()
                {
                    return Err(setup_value_refusal(
                        super::interface::IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch,
                    ));
                }
                if !override_decl
                    .accepted_incident_alert_forms()
                    .is_subset(canonical.accepted_incident_alert_forms())
                {
                    return Err(setup_value_refusal(
                        super::interface::IpcOperatorEscalationAdapterSetupError::OverrideAcceptedFormsWidened,
                    ));
                }
            }

            let sink = LocalIpcEscalationSinkFixture::start(params.initial_unix_millis).map_err(
                |_msg| {
                    IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
                        cause: IpcOperatorEscalationErrorCause::Transport {
                            phase: IpcTransportPhase::ConnectBeforeTransmit,
                            failure_kind: IpcTransportFailureKind::PlatformIoFault,
                        },
                        escalated_capability: None,
                        durable_job_state: None,
                    })
                    .into_family_error()
                },
            )?;

            let settings =
                build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
                    sink_endpoint: Some(sink.endpoint().clone()),
                    ..Default::default()
                });
            let contract_timing_policy =
                idempotency_store_port::declaration::RetentionAndLeasePolicy::try_new(
                    idempotency_store_port::declaration::RetentionAndLeasePolicyConstructorParams {
                        lease_duration_millis:
                            operator_escalation_port::port_substitute::DEFAULT_SUBSTITUTE_LEASE_DURATION_MILLIS,
                        retention_duration_millis: 10_000_u64,
                    },
                )
                .map_err(|_| {
                    IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
                        cause: IpcOperatorEscalationErrorCause::Transport {
                            phase: IpcTransportPhase::ConnectBeforeTransmit,
                            failure_kind: IpcTransportFailureKind::PlatformIoFault,
                        },
                        escalated_capability: None,
                        durable_job_state: None,
                    })
                    .into_family_error()
                })?;
            let declaration = build_ipc_operator_escalation_declaration(
                IpcOperatorEscalationDeclarationOverrides {
                    settings: Some(settings),
                    timing_policy: Some(contract_timing_policy),
                    ..Default::default()
                },
            );
            let timing_policy = declaration.idempotency_store_selection().timing_policy();
            let digest_witness = build_escalation_digest_key_material(
                EscalationDigestKeyMaterialOverrides::default(),
            );

            let store_decl = build_idempotency_store_declaration(Default::default());
            let store_sub = Arc::new(build_idempotency_store_port_substitute(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    declaration: Some(store_decl.clone()),
                    initial_unix_millis: Some(params.initial_unix_millis),
                    ..Default::default()
                },
            ));
            let store_cloned: Arc<IdempotencyStorePortSubstitute> = Arc::clone(&store_sub);
            let store_port: Arc<dyn idempotency_store_port::port::IIdempotencyStorePort> =
                store_cloned;
            let idempotency_store = IdempotencyStoreCallDeps {
                members: BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    IdempotencyStoreRegisteredMember {
                        declaration: store_decl,
                        port: store_port,
                    },
                )]),
            };

            let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
                identifier: ClockIdentifier::OsClock,
                granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                accepted_request_forms: BTreeSet::from([
                    ClockRequestForm::WallClockSample,
                    ClockRequestForm::MonotonicSample,
                ]),
                can_raise_post_admission_refusal_or_failure: true,
            })
            .map_err(|err| {
                IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
                    cause: IpcOperatorEscalationErrorCause::Clock {
                        phase: IpcEscalationCallPhase::PreDispatch,
                        operation: IpcEscalationClockOperation::WallClock,
                        source: Box::new(clock_port::error::ClockError::new(
                            clock_port::error::ClockErrorConstructorParams {
                                disposition: clock_port::error::ClockDisposition::ValueRefusal,
                                cause: clock_port::error::ClockErrorCause::from_member_error(err),
                            },
                        )),
                    },
                    escalated_capability: None,
                    durable_job_state: None,
                })
                .into_family_error()
            })?;
            let clock_sub = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
                declaration: clock_decl.clone(),
                initial_service_state: ClockSubstituteServiceState::Operational,
                initial_wall_unix_millis: params.initial_unix_millis,
                initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
                auto_step_millis: 0_u64,
                couple_retry_wait_to_wall_clock: false,
                queued_faults: Vec::new(),
            })
            .map_err(|err| {
                OperatorEscalationError::new(OperatorEscalationErrorParams {
                    failure: OperatorEscalationTypedFailure::MemberSource {
                        disposition: OperatorEscalationDisposition::ValueRefusal,
                        source: Box::new(err),
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    },
                    degraded_dependency: DegradedDependencyKind::OsServiceManager,
                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                    idempotency_key: None,
                    escalated_capability: None,
                })
            })?;
            let clock = CallClockDeps {
                members: BTreeMap::from([(
                    ClockIdentifier::OsClock,
                    WiredClockMember {
                        declaration: clock_decl,
                        port: Box::new(clock_sub.clone()),
                    },
                )]),
            };

            let adapter = IpcOperatorEscalationAdapter::try_new(
                IpcOperatorEscalationAdapterConstructorParams {
                    declaration,
                    member_declaration_override: params.declaration_override,
                    digest_witness: digest_witness.clone(),
                    idempotency_store,
                    clock,
                },
            )
            .map_err(setup_value_refusal)?;

            let effective_decl = adapter.effective_member_declaration().clone();
            let controller = IpcOperatorEscalationAdapterFaultController {
                sink,
                clock: clock_sub,
                store: store_sub,
            };

            Ok(PreparedEscalationPortContractSubject {
                declaration: effective_decl,
                port: Arc::new(adapter),
                digest_witness,
                timing_policy,
                current_unix_millis: params.initial_unix_millis,
                fault_controller: Some(Arc::new(controller)),
            })
        })
    }
}

fn setup_value_refusal(
    err: super::interface::IpcOperatorEscalationAdapterSetupError,
) -> OperatorEscalationError {
    OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::ValueRefusal,
            source: Box::new(err),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: None,
        escalated_capability: None,
    })
}
