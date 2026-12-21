//! [`SeedHostSubstituteHarness`] construction, accessors, and [`ISeedHostContractHarness`], [`ISeedHostPortContractSubjectFactory`], [`ISeedHostPortContractClock`], and [`ISeedHostPortContractFaultInjector`] implementations for [`super`].

use std::future::ready;
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use idempotency_store_port::declaration::{IdempotencyNamespace, RetentionAndLeasePolicy};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams,
};

use crate::call::{
    ISeedHostContractHarness, MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload,
    SeedHostMemberHandle, SpawnHarnessMemberFuture, SpawnHarnessMemberParams,
    SpawnHarnessMemberPayload, build_structural_seed_host_merkle_fixture,
};
use crate::declaration::{SeedHostDeclaration, SeedHostOperationKind};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostRecoverableValueRefusal,
};

use super::interface::{
    AdvanceSeedHostClockParams, AdvanceSeedHostClockPayload, AdvanceSeedHostContractClockFuture,
    AdvanceSeedHostContractClockParams, AdvanceSeedHostContractClockPayload,
    BuildSubstituteReconcileDepsParams, BuildSubstituteReconcileDepsPayload, ChallengeFaultStaged,
    ChallengeSimulationTarget, ConfigureChallengeSimulationParams,
    ConfigureChallengeSimulationPayload, ISeedHostPortContractClock,
    ISeedHostPortContractFaultInjector, ISeedHostPortContractSubjectFactory,
    InFlightInterruptionStaged, InterruptInFlightStageFuture, InterruptInFlightStageParams,
    InterruptInFlightStagePayload, PrepareSeedHostContractSubjectFuture,
    PrepareSeedHostContractSubjectParams, PrepareSeedHostContractSubjectPayload,
    PreparedSeedHostContractSubject, ReadPortSubjectDeclarationParams,
    ReadPortSubjectDeclarationPayload, SeedHostChallengeSimulationMode, SeedHostPortSubstitute,
    SeedHostSubstituteControlError, SeedHostSubstituteFromHarnessParams, SeedHostSubstituteHarness,
    SeedHostSubstituteHarnessConstructorParams, SeedHostSubstituteHarnessTryNewReturn,
    SeedHostSubstituteSetupError, SeedHostSubstituteState, SharedSeedHostPortContractClock,
    SharedSeedHostPortContractFaultInjector, StageContractChallengeFaultFuture,
    StageContractChallengeFaultParams, StageContractChallengeFaultPayload,
    TransitionSeedHostStateParams, TransitionSeedHostStatePayload,
};
use super::setup_and_control::{
    build_default_store_declaration, build_public_multi_use_outcome_form, validate_setup_inputs,
};

impl SeedHostSubstituteHarness {
    /// Validates initial virtual clock, `32`-byte `WrappingKey` digest secret, and store timing policy, constructing a reusable substitute harness.
    pub fn try_new(
        params: SeedHostSubstituteHarnessConstructorParams,
    ) -> SeedHostSubstituteHarnessTryNewReturn {
        let nonzero_ts =
            validate_setup_inputs(params.default_initial_unix_millis, &params.digest_secret)?;
        let store_declaration = build_default_store_declaration()
            .map_err(SeedHostSubstituteSetupError::IdempotencyDeclaration)?;
        let _ = params
            .store_timing_policy
            .validate_against_bounds(
                store_declaration.lease_duration_bounds(),
                store_declaration.retention_bounds(),
            )
            .map_err(SeedHostSubstituteSetupError::IdempotencyDeclaration)?;
        let store_subject_factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
                declaration: store_declaration,
                default_initial_unix_millis: nonzero_ts.get(),
                wrapping_key: params.digest_secret.clone(),
            },
        )
        .map_err(SeedHostSubstituteSetupError::IdempotencyStoreSetup)?;

        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis: nonzero_ts,
            digest_secret: params.digest_secret,
            store_namespace: params.store_namespace,
            store_timing_policy: params.store_timing_policy,
            store_subject_factory,
        })
    }

    /// Borrows the validated member [`SeedHostDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &SeedHostDeclaration {
        &self.declaration
    }

    /// Returns the validated default initial virtual-clock timestamp in Unix milliseconds.
    #[must_use]
    pub const fn default_initial_unix_millis(&self) -> u64 {
        self.default_initial_unix_millis.get()
    }

    /// Returns the validated nonzero default initial virtual-clock timestamp.
    #[must_use]
    pub const fn default_initial_nonzero_unix_millis(&self) -> NonZeroU64 {
        self.default_initial_unix_millis
    }

    /// Borrows the validated holder-scoped [`IdempotencyNamespace`].
    #[must_use]
    pub const fn store_namespace(&self) -> &IdempotencyNamespace {
        &self.store_namespace
    }

    /// Returns the validated [`RetentionAndLeasePolicy`].
    #[must_use]
    pub const fn store_timing_policy(&self) -> RetentionAndLeasePolicy {
        self.store_timing_policy
    }
}

impl ISeedHostContractHarness for SeedHostSubstituteHarness {
    fn read_declaration(
        &self,
        _params: ReadHarnessDeclarationParams,
        _payload: ReadHarnessDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.declaration.clone()
    }

    fn spawn_member<'a>(
        &'a self,
        params: SpawnHarnessMemberParams,
        _payload: SpawnHarnessMemberPayload,
    ) -> SpawnHarnessMemberFuture<'a> {
        let substitute =
            SeedHostPortSubstitute::from_harness(SeedHostSubstituteFromHarnessParams {
                harness: self.clone(),
                declaration: params.declaration,
                initial_state: SeedHostSubstituteState::Healthy,
                default_challenge_mode: SeedHostChallengeSimulationMode::AuthenticCustody,
                initial_unix_millis: self.default_initial_unix_millis,
            });
        let handle: SeedHostMemberHandle = Arc::new(substitute);
        Box::pin(ready(Ok(handle)))
    }

    fn materialize_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        Box::pin(ready(build_structural_seed_host_merkle_fixture(
            params, payload,
        )))
    }
}

impl ISeedHostPortContractSubjectFactory for SeedHostSubstituteHarness {
    fn read_subject_declaration(
        &self,
        _params: ReadPortSubjectDeclarationParams,
        _payload: ReadPortSubjectDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.declaration.clone()
    }

    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareSeedHostContractSubjectParams,
        _payload: PrepareSeedHostContractSubjectPayload,
    ) -> PrepareSeedHostContractSubjectFuture<'a> {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            let err = SeedHostError::new(SeedHostErrorParams {
                operation: None,
                cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                    member_id: Some(params.declaration.member_id()),
                    refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                        slot: None,
                        source: Box::new(SeedHostBoundaryError::IdempotencyPrimitive(
                            IdempotencyPrimitiveError::ZeroIssueTimestamp,
                        )),
                    },
                    custody: SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: None,
                    },
                },
            });
            return Box::pin(ready(Err(err)));
        };

        let substitute =
            SeedHostPortSubstitute::from_harness(SeedHostSubstituteFromHarnessParams {
                harness: self.clone(),
                declaration: params.declaration.clone(),
                initial_state: SeedHostSubstituteState::Healthy,
                default_challenge_mode: SeedHostChallengeSimulationMode::AuthenticCustody,
                initial_unix_millis: nonzero_ts,
            });
        let reconcile_deps = substitute.reconcile_dependencies(
            BuildSubstituteReconcileDepsParams,
            BuildSubstituteReconcileDepsPayload,
        );
        let store_id = substitute.store_declaration.identifier();
        let store_plan_params = substitute.store_plan_params.clone();
        let shared = Arc::new(substitute);
        let member_arc = Arc::clone(&shared);
        let clock_arc = Arc::clone(&shared);
        let member_handle: SeedHostMemberHandle = member_arc;
        let clock_controller: SharedSeedHostPortContractClock = clock_arc;
        let fault_injector: SharedSeedHostPortContractFaultInjector = shared;
        let prepared = PreparedSeedHostContractSubject {
            declaration: params.declaration,
            member_handle,
            reconcile_deps,
            store_identifier: store_id,
            store_plan_params,
            expected_outcome_form: build_public_multi_use_outcome_form(),
            current_unix_millis: nonzero_ts.get(),
            clock_controller,
            fault_injector: Some(fault_injector),
        };
        Box::pin(ready(Ok(prepared)))
    }

    fn materialize_subject_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        Box::pin(ready(build_structural_seed_host_merkle_fixture(
            params, payload,
        )))
    }
}

impl ISeedHostPortContractClock for SeedHostPortSubstitute {
    fn advance_subject_clock<'a>(
        &'a self,
        params: AdvanceSeedHostContractClockParams,
        _payload: AdvanceSeedHostContractClockPayload,
    ) -> AdvanceSeedHostContractClockFuture<'a> {
        let result = self
            .advance_virtual_clock(
                AdvanceSeedHostClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSeedHostClockPayload,
            )
            .map(|adv| adv.current_unix_millis)
            .map_err(|ctrl_err| {
                SeedHostError::new(SeedHostErrorParams {
                    operation: None,
                    cause: SeedHostInfallibleCause::from_member_source(
                        self.declaration.member_id(),
                        ctrl_err,
                        SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                            unconsumed_single_use_ticket: None,
                        },
                    ),
                })
            });
        Box::pin(ready(result))
    }
}

impl ISeedHostPortContractFaultInjector for SeedHostPortSubstitute {
    fn stage_challenge_fault<'a>(
        &'a self,
        params: StageContractChallengeFaultParams,
        payload: StageContractChallengeFaultPayload,
    ) -> StageContractChallengeFaultFuture<'a> {
        let member_id = self.declaration.member_id();
        let result = self
            .configure_challenge_simulation(
                ConfigureChallengeSimulationParams { mode: params.mode },
                ConfigureChallengeSimulationPayload {
                    target: ChallengeSimulationTarget::Holding {
                        object_role: params.object_role,
                        target_root: payload.target_root,
                    },
                },
            )
            .map(|_| ChallengeFaultStaged {
                mode: params.mode,
                object_role: params.object_role,
            })
            .map_err(|ctrl_err| {
                match ctrl_err {
                SeedHostSubstituteControlError::ObjectRoleOutsideAuthorityScope { object_role } => {
                    SeedHostError::new(SeedHostErrorParams {
                        operation: Some(SeedHostOperationKind::ChallengeCustody),
                        cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                            member_id: Some(member_id),
                            refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                                operation: SeedHostOperationKind::ChallengeCustody,
                                object_role: Some(object_role),
                                holding_kind: None,
                                scheme_id: payload.target_root.scheme_id(),
                            },
                            unconsumed_single_use_ticket: None,
                        },
                    })
                }
                SeedHostSubstituteControlError::CommitmentSchemeOutsideAuthorityScope {
                    scheme_id,
                } => SeedHostError::new(SeedHostErrorParams {
                    operation: Some(SeedHostOperationKind::ChallengeCustody),
                    cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                        member_id: Some(member_id),
                        refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                            operation: SeedHostOperationKind::ChallengeCustody,
                            object_role: Some(params.object_role),
                            holding_kind: None,
                            scheme_id,
                        },
                        unconsumed_single_use_ticket: None,
                    },
                }),
                other @ (SeedHostSubstituteControlError::MemberIdentifierMismatch { .. }
                | SeedHostSubstituteControlError::AuthorityScopeWideningForbidden { .. }
                | SeedHostSubstituteControlError::HoldingKindOutsideAuthorityScope { .. }
                | SeedHostSubstituteControlError::ResumingTransferExceedsAuthorityQuota { .. }
                | SeedHostSubstituteControlError::HoldingAlreadyPresentForResumingStage { .. }
                | SeedHostSubstituteControlError::IdempotencyStoreControl(_)
                | SeedHostSubstituteControlError::Declaration(_)) => {
                    SeedHostError::new(SeedHostErrorParams {
                        operation: Some(SeedHostOperationKind::ChallengeCustody),
                        cause: SeedHostInfallibleCause::from_member_source(
                            member_id,
                            other,
                            SeedHostDispositionCustody::PreEffect {
                                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                unconsumed_single_use_ticket: None,
                            },
                        ),
                    })
                }
            }
            });
        Box::pin(ready(result))
    }

    fn interrupt_next_in_flight_stage<'a>(
        &'a self,
        params: InterruptInFlightStageParams,
        _payload: InterruptInFlightStagePayload,
    ) -> InterruptInFlightStageFuture<'a> {
        let target_state = if params.enabled {
            SeedHostSubstituteState::AmbiguousInFlightAfterLeaseGrant
        } else {
            SeedHostSubstituteState::Healthy
        };
        let _ = self.transition_service_state(
            TransitionSeedHostStateParams { target_state },
            TransitionSeedHostStatePayload,
        );
        Box::pin(ready(Ok(InFlightInterruptionStaged {
            enabled: params.enabled,
        })))
    }
}
