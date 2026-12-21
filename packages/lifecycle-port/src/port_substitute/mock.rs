//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`super`], re-exporting control/seeding builders from [`super::mock_control`] and contract-harness builders plus [`mock_run_lifecycle_port_contract`] from [`super::mock_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParamsOverrides, IdempotencyNamespace,
    IdempotencyNamespaceConstructorParamsOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParamsOverrides,
    build_derived_table_plan_params, build_idempotency_namespace, build_retention_and_lease_policy,
    build_retention_and_lease_policy_constructor_params,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_compatibility_suite_id,
    build_principal_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalitySpec,
    LifecycleHostPlatform, LifecycleLockScope, LifecycleMemberDeclaration,
    LifecycleMemberDeclarationParamsOverrides, LifecycleMemberFinalityProfile,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleUnitName, LifecycleUnitNameConstructorParamsOverrides,
    MAX_LIFECYCLE_DEADLINE_MILLIS, build_lifecycle_member_declaration, build_lifecycle_unit_name,
};
use crate::reconcile::{
    LifecycleFingerprintCheck, LifecycleFingerprintCheckOverrides,
    build_lifecycle_fingerprint_check,
};

use super::interface::{
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, DEFAULT_LIFECYCLE_SUBSTITUTE_NAMESPACE,
    LifecycleHostUnitKey, LifecyclePortSubstitute, LifecyclePortSubstituteConstructorParams,
    LifecycleSimulatedLockEntry, LifecycleSimulatedServiceEntry,
    LifecycleSubstituteFromFactoryParams, LifecycleSubstituteInstanceId,
    LifecycleSubstituteInstanceIdConstructorParams, LifecycleSubstituteInstanceIdFromNonZeroParams,
    LifecycleSubstituteSnapshot, LifecycleSubstituteState, LifecycleSubstituteSubjectFactory,
};

pub use super::mock_contract::{
    AdvanceLifecycleContractClockParamsOverrides, AdvanceLifecycleContractClockPayloadOverrides,
    ApplyLifecycleContractFaultParamsOverrides, ApplyLifecycleContractFaultPayloadOverrides,
    LifecycleContractFaultAppliedOverrides, LifecyclePortContractDepsOverrides,
    LifecyclePortContractParamsOverrides, LifecyclePortContractPayloadOverrides,
    LifecyclePortContractReportOverrides,
    LifecycleSubstituteSubjectFactoryConstructorParamsOverrides,
    PrepareLifecycleContractSubjectParamsOverrides,
    PrepareLifecycleContractSubjectPayloadOverrides, PreparedLifecyclePortContractSubjectOverrides,
    build_advance_lifecycle_contract_clock_params, build_advance_lifecycle_contract_clock_payload,
    build_apply_lifecycle_contract_fault_params, build_apply_lifecycle_contract_fault_payload,
    build_lifecycle_contract_fault_applied, build_lifecycle_port_contract_deps,
    build_lifecycle_port_contract_params, build_lifecycle_port_contract_payload,
    build_lifecycle_port_contract_report, build_lifecycle_substitute_subject_factory,
    build_lifecycle_substitute_subject_factory_constructor_params,
    build_prepare_lifecycle_contract_subject_params,
    build_prepare_lifecycle_contract_subject_payload, build_prepared_lifecycle_contract_subject,
    mock_run_lifecycle_port_contract,
};
pub use super::mock_control::{
    AdvanceLifecycleSubstituteClockParamsOverrides,
    AdvanceLifecycleSubstituteClockPayloadOverrides,
    InspectLifecycleSubstituteSnapshotParamsOverrides,
    InspectLifecycleSubstituteSnapshotPayloadOverrides, LifecycleLockStateSeededOverrides,
    LifecycleServiceStateSeededOverrides, LifecycleSubstituteClockAdvancedOverrides,
    LifecycleSubstituteStateTransitionedOverrides, SeedLifecycleLockStateParamsOverrides,
    SeedLifecycleLockStatePayloadOverrides, SeedLifecycleServiceStateParamsOverrides,
    SeedLifecycleServiceStatePayloadOverrides, SpawnLifecyclePeerInstanceParamsOverrides,
    SpawnLifecyclePeerInstancePayloadOverrides, TransitionLifecycleSubstituteStateParamsOverrides,
    TransitionLifecycleSubstituteStatePayloadOverrides,
    build_advance_lifecycle_substitute_clock_params,
    build_advance_lifecycle_substitute_clock_payload,
    build_inspect_lifecycle_substitute_snapshot_params,
    build_inspect_lifecycle_substitute_snapshot_payload, build_lifecycle_lock_state_seeded,
    build_lifecycle_service_state_seeded, build_lifecycle_substitute_clock_advanced,
    build_lifecycle_substitute_state_transitioned, build_seed_lifecycle_lock_state_params,
    build_seed_lifecycle_lock_state_payload, build_seed_lifecycle_service_state_params,
    build_seed_lifecycle_service_state_payload, build_spawn_lifecycle_peer_instance_params,
    build_spawn_lifecycle_peer_instance_payload,
    build_transition_lifecycle_substitute_state_params,
    build_transition_lifecycle_substitute_state_payload,
};

pub(super) const DEFAULT_CLOCK_STEP_MILLIS: u64 = 5_000_u64;
const DEFAULT_LOCK_TTL_MILLIS: u64 = 10_000_u64;
const DEFAULT_STORE_LEASE_DURATION_MILLIS: u64 = 5_000_u64;
const DEFAULT_STORE_RETENTION_DURATION_MILLIS: u64 = 60_000_u64;

pub(super) fn build_default_substitute_declaration() -> LifecycleMemberDeclaration {
    build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
        finality_profile: Some(LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: LifecycleFinalitySpec::Compensable {
                refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            },
        }),
        ..Default::default()
    })
}

pub(super) fn build_default_substitute_namespace() -> IdempotencyNamespace {
    build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides {
        namespace: Some(DEFAULT_LIFECYCLE_SUBSTITUTE_NAMESPACE.to_owned()),
    })
}

pub(super) fn build_default_store_plan_params() -> IdempotencyStorePlanParams {
    let timing_policy =
        RetentionAndLeasePolicy::try_new(build_retention_and_lease_policy_constructor_params(
            RetentionAndLeasePolicyConstructorParamsOverrides {
                lease_duration_millis: Some(DEFAULT_STORE_LEASE_DURATION_MILLIS),
                retention_duration_millis: Some(DEFAULT_STORE_RETENTION_DURATION_MILLIS),
            },
        ))
        .unwrap_or_else(|_| build_retention_and_lease_policy(Default::default()));
    IdempotencyStorePlanParams::from_operations(build_derived_table_plan_params(
        DerivedTablePlanParamsOverrides {
            namespace: Some(build_default_substitute_namespace()),
            timing_policy: Some(timing_policy),
            primary_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            additional_tables: Some(BTreeSet::new()),
            primary_operation: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            additional_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
                IdempotencyStoreOperationKind::ListLapsedRecords,
            ])),
        },
    ))
}

/// Optional field overrides for [`build_lifecycle_substitute_instance_id_from_nonzero_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteInstanceIdFromNonZeroParamsOverrides {
    /// Optional replacement nonzero peer-instance identifier.
    pub id: Option<NonZeroU64>,
}

/// Builds valid [`LifecycleSubstituteInstanceIdFromNonZeroParams`].
#[must_use]
pub const fn build_lifecycle_substitute_instance_id_from_nonzero_params(
    overrides: LifecycleSubstituteInstanceIdFromNonZeroParamsOverrides,
) -> LifecycleSubstituteInstanceIdFromNonZeroParams {
    LifecycleSubstituteInstanceIdFromNonZeroParams {
        id: match overrides.id {
            Some(id) => id,
            None => NonZeroU64::MIN,
        },
    }
}

/// Optional field overrides for [`build_lifecycle_substitute_instance_id_constructor_params`] and [`build_lifecycle_substitute_instance_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteInstanceIdConstructorParamsOverrides {
    /// Optional replacement raw peer-instance identifier.
    pub raw_id: Option<u64>,
}

/// Builds valid [`LifecycleSubstituteInstanceIdConstructorParams`].
#[must_use]
pub const fn build_lifecycle_substitute_instance_id_constructor_params(
    overrides: LifecycleSubstituteInstanceIdConstructorParamsOverrides,
) -> LifecycleSubstituteInstanceIdConstructorParams {
    LifecycleSubstituteInstanceIdConstructorParams {
        raw_id: match overrides.raw_id {
            Some(raw_id) => raw_id,
            None => 1_u64,
        },
    }
}

/// Builds a real validated [`LifecycleSubstituteInstanceId`].
#[must_use]
pub fn build_lifecycle_substitute_instance_id(
    overrides: LifecycleSubstituteInstanceIdConstructorParamsOverrides,
) -> LifecycleSubstituteInstanceId {
    let params = build_lifecycle_substitute_instance_id_constructor_params(overrides);
    match LifecycleSubstituteInstanceId::try_new(params) {
        Ok(id) => id,
        Err(_) => LifecycleSubstituteInstanceId::initial(),
    }
}

/// Optional field overrides for [`build_lifecycle_host_unit_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleHostUnitKeyOverrides {
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement principal identifier width form.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement canonical OS unit or lock name.
    pub service_unit_id: Option<LifecycleUnitName>,
}

/// Builds a valid [`LifecycleHostUnitKey`].
#[must_use]
pub fn build_lifecycle_host_unit_key(
    overrides: LifecycleHostUnitKeyOverrides,
) -> LifecycleHostUnitKey {
    LifecycleHostUnitKey {
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        service_unit_id: overrides.service_unit_id.unwrap_or_else(|| {
            build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_simulated_lock_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleSimulatedLockEntryOverrides {
    /// Optional replacement holder peer-instance identifier.
    pub holder_instance_id: Option<LifecycleSubstituteInstanceId>,
    /// Optional replacement holder principal.
    pub owner_principal: Option<PrincipalId>,
    /// Optional replacement monotonic fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement acquisition timestamp in Unix milliseconds.
    pub acquired_at_unix_millis: Option<u64>,
    /// Optional replacement lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement provisional flag.
    pub provisional: Option<bool>,
}

/// Builds a valid [`LifecycleSimulatedLockEntry`].
#[must_use]
pub fn build_lifecycle_simulated_lock_entry(
    overrides: LifecycleSimulatedLockEntryOverrides,
) -> LifecycleSimulatedLockEntry {
    let acquired_at_unix_millis = overrides
        .acquired_at_unix_millis
        .unwrap_or(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS);
    let lease_expires_at_unix_millis = overrides
        .lease_expires_at_unix_millis
        .unwrap_or_else(|| acquired_at_unix_millis.saturating_add(DEFAULT_LOCK_TTL_MILLIS));
    LifecycleSimulatedLockEntry {
        holder_instance_id: overrides
            .holder_instance_id
            .unwrap_or_else(LifecycleSubstituteInstanceId::initial),
        owner_principal: overrides.owner_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        acquired_at_unix_millis,
        lease_expires_at_unix_millis,
        provisional: overrides.provisional.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_lifecycle_simulated_service_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleSimulatedServiceEntryOverrides {
    /// Optional replacement holder principal.
    pub owner_principal: Option<PrincipalId>,
    /// Optional replacement compatibility suite identifier.
    pub compatibility_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement service registration state.
    pub registration_state: Option<LifecycleServiceRegistrationState>,
    /// Optional replacement service runtime state.
    pub runtime_state: Option<LifecycleServiceRuntimeState>,
    /// Optional replacement restart policy.
    pub restart_policy: Option<LifecycleRestartPolicy>,
    /// Optional explicit `Option<CtMerkle512Root>` binary root commitment.
    pub active_binary_root: Option<Option<CtMerkle512Root>>,
    /// Optional replacement observed monotonic fencing token.
    pub observed_fencing_token: Option<FencingToken>,
    /// Optional replacement last-update timestamp in Unix milliseconds.
    pub updated_at_unix_millis: Option<u64>,
}

/// Builds a valid [`LifecycleSimulatedServiceEntry`].
#[must_use]
pub fn build_lifecycle_simulated_service_entry(
    overrides: LifecycleSimulatedServiceEntryOverrides,
) -> LifecycleSimulatedServiceEntry {
    let registration_state = overrides
        .registration_state
        .unwrap_or(LifecycleServiceRegistrationState::InstalledEnabled);
    let active_binary_root = overrides.active_binary_root.unwrap_or_else(|| {
        if registration_state == LifecycleServiceRegistrationState::NotInstalled {
            None
        } else {
            Some(build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            ))
        }
    });
    LifecycleSimulatedServiceEntry {
        owner_principal: overrides.owner_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        compatibility_suite: overrides.compatibility_suite.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        registration_state,
        runtime_state: overrides
            .runtime_state
            .unwrap_or(LifecycleServiceRuntimeState::Running),
        restart_policy: overrides
            .restart_policy
            .unwrap_or(LifecycleRestartPolicy::OnFailure),
        active_binary_root,
        observed_fencing_token: overrides.observed_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        updated_at_unix_millis: overrides
            .updated_at_unix_millis
            .unwrap_or(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_lifecycle_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleSubstituteSnapshotOverrides {
    /// Optional replacement peer-instance identifier.
    pub instance_id: Option<LifecycleSubstituteInstanceId>,
    /// Optional replacement member declaration.
    pub declaration: Option<LifecycleMemberDeclaration>,
    /// Optional replacement holder namespace.
    pub store_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement active substitute state.
    pub active_state: Option<LifecycleSubstituteState>,
    /// Optional replacement current virtual-clock timestamp.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement active lock count.
    pub active_lock_count: Option<usize>,
    /// Optional replacement tracked service count.
    pub tracked_service_count: Option<usize>,
    /// Optional replacement staged command count.
    pub staged_command_count: Option<usize>,
}

/// Builds a valid [`LifecycleSubstituteSnapshot`].
#[must_use]
pub fn build_lifecycle_substitute_snapshot(
    overrides: LifecycleSubstituteSnapshotOverrides,
) -> LifecycleSubstituteSnapshot {
    LifecycleSubstituteSnapshot {
        instance_id: overrides
            .instance_id
            .unwrap_or_else(LifecycleSubstituteInstanceId::initial),
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        store_namespace: overrides
            .store_namespace
            .unwrap_or_else(build_default_substitute_namespace),
        active_state: overrides
            .active_state
            .unwrap_or(LifecycleSubstituteState::Healthy),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS),
        active_lock_count: overrides.active_lock_count.unwrap_or(0_usize),
        tracked_service_count: overrides.tracked_service_count.unwrap_or(0_usize),
        staged_command_count: overrides.staged_command_count.unwrap_or(0_usize),
    }
}

/// Optional field overrides for [`build_lifecycle_port_substitute_constructor_params`] and [`build_lifecycle_port_substitute`].
#[derive(Clone, Default)]
pub struct LifecyclePortSubstituteConstructorParamsOverrides {
    /// Optional replacement static member declaration.
    pub declaration: Option<LifecycleMemberDeclaration>,
    /// Optional replacement initial [`LifecycleSubstituteState`].
    pub initial_state: Option<LifecycleSubstituteState>,
    /// Optional replacement initial virtual-clock Unix timestamp.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement configured supervisor deadline ceiling.
    pub configured_deadline_millis: Option<u64>,
    /// Optional replacement backing `idempotency-store-port` member table.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement holder-scoped `idempotency-store-port` call parameters.
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional explicit `Option<IdempotencyStorePortSubstitute>` linked clock substitute.
    pub store_clock_substitute: Option<Option<IdempotencyStorePortSubstitute>>,
    /// Optional replacement `KMAC256` fingerprint check parameters.
    pub fingerprint_check: Option<LifecycleFingerprintCheck>,
}

/// Builds valid [`LifecyclePortSubstituteConstructorParams`] backed by a confined in-memory [`IdempotencyStorePortSubstitute`].
#[must_use]
pub fn build_lifecycle_port_substitute_constructor_params(
    overrides: LifecyclePortSubstituteConstructorParamsOverrides,
) -> LifecyclePortSubstituteConstructorParams {
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS);
    let store_call_params = overrides.store_call_params.unwrap_or_else(|| {
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(IdempotencyStoreIdentifier::Redb),
            plan_params: Some(build_default_store_plan_params()),
        })
    });
    let (idempotency_store, default_clock_sub) = match overrides.idempotency_store {
        Some(store) => (store, None),
        None => {
            let store_sub = build_idempotency_store_port_substitute(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    initial_unix_millis: Some(initial_unix_millis),
                    confined_namespace: Some(Some(
                        store_call_params.plan_params.namespace().clone(),
                    )),
                    ..Default::default()
                },
            );
            let registered = build_idempotency_store_registered_member(
                Arc::new(store_sub.clone()),
                IdempotencyStoreRegisteredMemberOverrides::default(),
            );
            let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(store_call_params.identifier, registered)])),
            });
            (deps, Some(store_sub))
        }
    };
    let store_clock_substitute = overrides
        .store_clock_substitute
        .unwrap_or(default_clock_sub);
    LifecyclePortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        initial_state: overrides
            .initial_state
            .unwrap_or(LifecycleSubstituteState::Healthy),
        initial_unix_millis,
        configured_deadline_millis: overrides
            .configured_deadline_millis
            .unwrap_or(MAX_LIFECYCLE_DEADLINE_MILLIS),
        idempotency_store,
        store_call_params,
        store_clock_substitute,
        fingerprint_check: overrides.fingerprint_check.unwrap_or_else(|| {
            build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides::default())
        }),
    }
}

/// Builds a real stateful [`LifecyclePortSubstitute`] from valid overrides.
#[must_use]
pub fn build_lifecycle_port_substitute(
    overrides: LifecyclePortSubstituteConstructorParamsOverrides,
) -> LifecyclePortSubstitute {
    let params = build_lifecycle_port_substitute_constructor_params(overrides);
    match LifecyclePortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let factory = build_lifecycle_substitute_subject_factory(Default::default());
            LifecyclePortSubstitute::from_subject_factory(LifecycleSubstituteFromFactoryParams {
                initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
                factory,
                initial_state: LifecycleSubstituteState::Healthy,
            })
        }
    }
}

/// Optional field overrides for [`build_lifecycle_substitute_from_factory_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LifecycleSubstituteFromFactoryParamsOverrides {
    /// Optional replacement validated [`LifecycleSubstituteSubjectFactory`].
    pub factory: Option<LifecycleSubstituteSubjectFactory>,
    /// Optional replacement initial [`LifecycleSubstituteState`].
    pub initial_state: Option<LifecycleSubstituteState>,
    /// Optional replacement nonzero initial virtual-clock timestamp.
    pub initial_unix_millis: Option<NonZeroU64>,
}

/// Builds valid [`LifecycleSubstituteFromFactoryParams`].
#[must_use]
pub fn build_lifecycle_substitute_from_factory_params(
    overrides: LifecycleSubstituteFromFactoryParamsOverrides,
) -> LifecycleSubstituteFromFactoryParams {
    let factory = overrides
        .factory
        .unwrap_or_else(|| build_lifecycle_substitute_subject_factory(Default::default()));
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    LifecycleSubstituteFromFactoryParams {
        factory,
        initial_state: overrides
            .initial_state
            .unwrap_or(LifecycleSubstituteState::Healthy),
        initial_unix_millis,
    }
}
