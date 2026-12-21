//! Reusable `test-support` builders for port-contract clock, fault-injector, subject-factory, and runner structs plus [`mock_run_lifecycle_port_contract`] in [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    build_idempotency_store_port_substitute, build_idempotency_store_substitute_subject_factory,
};

use crate::call::{DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM, LifecycleContractRegressionCase};
use crate::declaration::{
    LifecycleIdentifier, LifecycleMemberDeclaration, MAX_LIFECYCLE_DEADLINE_MILLIS,
};
use crate::port::ILifecyclePort;
use crate::reconcile::{
    LifecycleFingerprintCheck, LifecycleFingerprintCheckOverrides, SharedLifecyclePort,
    build_lifecycle_fingerprint_check,
};

use super::interface::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    ApplyLifecycleContractFaultParams, ApplyLifecycleContractFaultPayload,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, LifecycleContractFaultApplied,
    LifecycleHostUnitKey, LifecyclePortContractDeps, LifecyclePortContractFn,
    LifecyclePortContractFuture, LifecyclePortContractParams, LifecyclePortContractPayload,
    LifecyclePortContractReport, LifecycleSubstituteSubjectFactory,
    LifecycleSubstituteSubjectFactoryConstructorParams, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, PreparedLifecyclePortContractSubject,
    SharedLifecyclePortContractClock, SharedLifecyclePortContractFaultInjector,
    SharedLifecyclePortContractSubjectFactory,
};
use super::interface_identifiers_and_errors::LifecyclePortContractFaultMode;
use super::mock::{build_default_store_plan_params, build_default_substitute_declaration};

const DEFAULT_CONTRACT_CLOCK_DELTA_MILLIS: u64 = 10_000_u64;
const DEFAULT_PORT_CONTRACT_SEED: [u8; 32] = [0x6D_u8; 32];
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 10_u16;
const DEFAULT_VERIFIED_CASE_COUNT: usize = 32_usize;

/// Optional field overrides for [`build_advance_lifecycle_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleContractClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceLifecycleContractClockParams`].
#[must_use]
pub const fn build_advance_lifecycle_contract_clock_params(
    overrides: AdvanceLifecycleContractClockParamsOverrides,
) -> AdvanceLifecycleContractClockParams {
    AdvanceLifecycleContractClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CONTRACT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_lifecycle_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleContractClockPayloadOverrides;

/// Builds valid [`AdvanceLifecycleContractClockPayload`].
#[must_use]
pub const fn build_advance_lifecycle_contract_clock_payload(
    _overrides: AdvanceLifecycleContractClockPayloadOverrides,
) -> AdvanceLifecycleContractClockPayload {
    AdvanceLifecycleContractClockPayload
}

/// Optional field overrides for [`build_apply_lifecycle_contract_fault_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyLifecycleContractFaultParamsOverrides {
    /// Optional replacement target [`LifecyclePortContractFaultMode`].
    pub fault_mode: Option<LifecyclePortContractFaultMode>,
}

/// Builds valid [`ApplyLifecycleContractFaultParams`].
#[must_use]
pub const fn build_apply_lifecycle_contract_fault_params(
    overrides: ApplyLifecycleContractFaultParamsOverrides,
) -> ApplyLifecycleContractFaultParams {
    ApplyLifecycleContractFaultParams {
        fault_mode: match overrides.fault_mode {
            Some(mode) => mode,
            None => LifecyclePortContractFaultMode::Normal,
        },
    }
}

/// Optional field overrides for [`build_apply_lifecycle_contract_fault_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyLifecycleContractFaultPayloadOverrides {
    /// Optional explicit `Option<LifecycleHostUnitKey>` target unit.
    pub target_unit: Option<Option<LifecycleHostUnitKey>>,
}

/// Builds valid [`ApplyLifecycleContractFaultPayload`].
#[must_use]
pub fn build_apply_lifecycle_contract_fault_payload(
    overrides: ApplyLifecycleContractFaultPayloadOverrides,
) -> ApplyLifecycleContractFaultPayload {
    ApplyLifecycleContractFaultPayload {
        target_unit: overrides.target_unit.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_lifecycle_contract_fault_applied`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleContractFaultAppliedOverrides {
    /// Optional replacement `active_fault_mode`.
    pub active_fault_mode: Option<LifecyclePortContractFaultMode>,
}

/// Builds valid [`LifecycleContractFaultApplied`].
#[must_use]
pub const fn build_lifecycle_contract_fault_applied(
    overrides: LifecycleContractFaultAppliedOverrides,
) -> LifecycleContractFaultApplied {
    LifecycleContractFaultApplied {
        active_fault_mode: match overrides.active_fault_mode {
            Some(mode) => mode,
            None => LifecyclePortContractFaultMode::Normal,
        },
    }
}

/// Optional field overrides for [`build_prepare_lifecycle_contract_subject_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareLifecycleContractSubjectParamsOverrides {
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`PrepareLifecycleContractSubjectParams`].
#[must_use]
pub const fn build_prepare_lifecycle_contract_subject_params(
    overrides: PrepareLifecycleContractSubjectParamsOverrides,
) -> PrepareLifecycleContractSubjectParams {
    PrepareLifecycleContractSubjectParams {
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_prepare_lifecycle_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareLifecycleContractSubjectPayloadOverrides;

/// Builds valid [`PrepareLifecycleContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_lifecycle_contract_subject_payload(
    _overrides: PrepareLifecycleContractSubjectPayloadOverrides,
) -> PrepareLifecycleContractSubjectPayload {
    PrepareLifecycleContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_lifecycle_contract_subject`].
#[derive(Clone, Default)]
pub struct PreparedLifecyclePortContractSubjectOverrides {
    /// Optional replacement static member declaration.
    pub declaration: Option<LifecycleMemberDeclaration>,
    /// Optional replacement backing `idempotency-store-port` member table.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement holder-scoped `idempotency-store-port` call parameters.
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement `KMAC256` fingerprint check parameters.
    pub fingerprint_check: Option<LifecycleFingerprintCheck>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional explicit `Option<SharedLifecyclePortContractFaultInjector>`.
    pub fault_injector: Option<Option<SharedLifecyclePortContractFaultInjector>>,
}

/// Builds a valid [`PreparedLifecyclePortContractSubject`] taking handed collaborator handles ahead of `overrides`.
#[must_use]
pub fn build_prepared_lifecycle_contract_subject(
    call_port: Box<dyn ILifecyclePort>,
    shared_port: SharedLifecyclePort,
    competing_port: Box<dyn ILifecyclePort>,
    clock_driver: SharedLifecyclePortContractClock,
    overrides: PreparedLifecyclePortContractSubjectOverrides,
) -> PreparedLifecyclePortContractSubject {
    let current_unix_millis = overrides
        .current_unix_millis
        .unwrap_or(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS);
    let store_call_params = overrides.store_call_params.unwrap_or_else(|| {
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(IdempotencyStoreIdentifier::Redb),
            plan_params: Some(build_default_store_plan_params()),
        })
    });
    let idempotency_store = overrides.idempotency_store.unwrap_or_else(|| {
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                initial_unix_millis: Some(current_unix_millis),
                confined_namespace: Some(Some(store_call_params.plan_params.namespace().clone())),
                ..Default::default()
            },
        );
        let registered = build_idempotency_store_registered_member(
            Arc::new(store_sub),
            IdempotencyStoreRegisteredMemberOverrides::default(),
        );
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(store_call_params.identifier, registered)])),
        })
    });
    PreparedLifecyclePortContractSubject {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        call_port,
        shared_port,
        competing_port,
        idempotency_store,
        store_call_params,
        fingerprint_check: overrides.fingerprint_check.unwrap_or_else(|| {
            build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides::default())
        }),
        current_unix_millis,
        clock_driver,
        fault_injector: overrides.fault_injector.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_lifecycle_substitute_subject_factory_constructor_params`] and [`build_lifecycle_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LifecycleSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement static member declaration.
    pub declaration: Option<LifecycleMemberDeclaration>,
    /// Optional replacement backing `idempotency-store-port` subject factory.
    pub store_factory: Option<IdempotencyStoreSubstituteSubjectFactory>,
    /// Optional replacement holder-scoped `idempotency-store-port` plan parameters.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement configured deadline ceiling in milliseconds.
    pub configured_deadline_millis: Option<u64>,
    /// Optional replacement `KMAC256` fingerprint check parameters.
    pub fingerprint_check: Option<LifecycleFingerprintCheck>,
}

/// Builds valid [`LifecycleSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_lifecycle_substitute_subject_factory_constructor_params(
    overrides: LifecycleSubstituteSubjectFactoryConstructorParamsOverrides,
) -> LifecycleSubstituteSubjectFactoryConstructorParams {
    LifecycleSubstituteSubjectFactoryConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        store_factory: overrides.store_factory.unwrap_or_else(|| {
            build_idempotency_store_substitute_subject_factory(
                IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                    default_initial_unix_millis: Some(
                        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
                    ),
                    ..Default::default()
                },
            )
        }),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_store_plan_params),
        configured_deadline_millis: overrides
            .configured_deadline_millis
            .unwrap_or(MAX_LIFECYCLE_DEADLINE_MILLIS),
        fingerprint_check: overrides.fingerprint_check.unwrap_or_else(|| {
            build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides::default())
        }),
    }
}

/// Builds a real validated [`LifecycleSubstituteSubjectFactory`] from valid overrides.
#[must_use]
pub fn build_lifecycle_substitute_subject_factory(
    overrides: LifecycleSubstituteSubjectFactoryConstructorParamsOverrides,
) -> LifecycleSubstituteSubjectFactory {
    let params = build_lifecycle_substitute_subject_factory_constructor_params(overrides);
    match LifecycleSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => LifecycleSubstituteSubjectFactory {
            declaration: build_default_substitute_declaration(),
            store_factory: build_idempotency_store_substitute_subject_factory(
                IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                    default_initial_unix_millis: Some(
                        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
                    ),
                    ..Default::default()
                },
            ),
            store_plan_params: build_default_store_plan_params(),
            configured_deadline_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
            fingerprint_check: build_lifecycle_fingerprint_check(
                LifecycleFingerprintCheckOverrides::default(),
            ),
        },
    }
}

/// Optional field overrides for [`build_lifecycle_port_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecyclePortContractDepsOverrides;

/// Builds valid [`LifecyclePortContractDeps`] taking handed `subject_factory` ahead of `overrides`.
#[must_use]
pub fn build_lifecycle_port_contract_deps(
    subject_factory: SharedLifecyclePortContractSubjectFactory,
    _overrides: LifecyclePortContractDepsOverrides,
) -> LifecyclePortContractDeps {
    LifecyclePortContractDeps { subject_factory }
}

/// Optional field overrides for [`build_lifecycle_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecyclePortContractParamsOverrides {
    /// Optional replacement `cases_per_form`.
    pub cases_per_form: Option<u32>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `require_fault_injection`.
    pub require_fault_injection: Option<bool>,
}

/// Builds valid [`LifecyclePortContractParams`].
#[must_use]
pub const fn build_lifecycle_port_contract_params(
    overrides: LifecyclePortContractParamsOverrides,
) -> LifecyclePortContractParams {
    LifecyclePortContractParams {
        cases_per_form: match overrides.cases_per_form {
            Some(count) => count,
            None => DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
        },
        require_fault_injection: match overrides.require_fault_injection {
            Some(flag) => flag,
            None => true,
        },
    }
}

/// Optional field overrides for [`build_lifecycle_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecyclePortContractPayloadOverrides {
    /// Optional replacement `32`-byte deterministic PRNG seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement persisted regression fixtures.
    pub regression_cases: Option<Vec<LifecycleContractRegressionCase>>,
}

/// Builds valid [`LifecyclePortContractPayload`].
#[must_use]
pub fn build_lifecycle_port_contract_payload(
    overrides: LifecyclePortContractPayloadOverrides,
) -> LifecyclePortContractPayload {
    LifecyclePortContractPayload {
        seed: overrides.seed.unwrap_or(DEFAULT_PORT_CONTRACT_SEED),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_lifecycle_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecyclePortContractReportOverrides {
    /// Optional replacement verified member identifier.
    pub member: Option<LifecycleIdentifier>,
    /// Optional replacement verified check count.
    pub verified_check_count: Option<u16>,
    /// Optional replacement verified case count.
    pub verified_case_count: Option<usize>,
}

/// Builds valid [`LifecyclePortContractReport`].
#[must_use]
pub const fn build_lifecycle_port_contract_report(
    overrides: LifecyclePortContractReportOverrides,
) -> LifecyclePortContractReport {
    LifecyclePortContractReport {
        member: match overrides.member {
            Some(id) => id,
            None => LifecycleIdentifier::Systemd,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        verified_case_count: match overrides.verified_case_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CASE_COUNT,
        },
    }
}

/// Standalone function mock implementing [`LifecyclePortContractFn`] with zero extra parameters and zero call-recording state.
#[must_use]
pub fn mock_run_lifecycle_port_contract<'a>(
    _deps: &'a LifecyclePortContractDeps,
    _params: LifecyclePortContractParams,
    _payload: LifecyclePortContractPayload,
) -> LifecyclePortContractFuture<'a> {
    let _signature_check: LifecyclePortContractFn = mock_run_lifecycle_port_contract;
    Box::pin(std::future::ready(Ok(
        build_lifecycle_port_contract_report(LifecyclePortContractReportOverrides::default()),
    )))
}
