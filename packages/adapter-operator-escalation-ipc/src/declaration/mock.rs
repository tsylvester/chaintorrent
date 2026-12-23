//! Reusable `test-support` owned-object `Overrides` and `build_*` builders and production-typed function mock for [`super`] (`XA-03`, `XA-04`, `RO-05`).

#![allow(clippy::expect_used)]

use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceOverrides, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyOverrides, build_idempotency_namespace,
    build_retention_and_lease_policy,
};

use crate::settings::{
    DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS, IpcOperatorEscalationSettings,
    IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
};

use super::interface::{
    DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS, DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
    DeclareIpcOperatorEscalationDeps, DeclareIpcOperatorEscalationFn,
    DeclareIpcOperatorEscalationParams, DeclareIpcOperatorEscalationReturn,
    DeclareIpcOperatorEscalationSuccessReturn, ESCALATION_LEASE_DEADLINE_MULTIPLIER,
    IpcEscalationClockSelection, IpcEscalationIdempotencyStoreSelection,
    IpcEscalationIdempotencyStoreSelectionParams, IpcOperatorEscalationDeclaration,
    IpcOperatorEscalationDeclarationParams,
};

fn default_idempotency_namespace() -> IdempotencyNamespace {
    build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some(DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE.to_owned()),
    })
}

fn default_timing_policy_for_deadline(call_deadline_millis: u64) -> RetentionAndLeasePolicy {
    let lease_duration_millis = call_deadline_millis
        .checked_mul(ESCALATION_LEASE_DEADLINE_MULTIPLIER)
        .expect("admitted call_deadline_millis multiplied by ESCALATION_LEASE_DEADLINE_MULTIPLIER fits u64");
    build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
        lease_duration_millis: Some(lease_duration_millis),
        retention_duration_millis: Some(DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS),
    })
}

/// Optional field overrides for [`build_ipc_escalation_idempotency_store_selection_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcEscalationIdempotencyStoreSelectionParamsOverrides {
    /// Optional replacement holder [`IdempotencyNamespace`] (defaults to [`DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE`]).
    pub idempotency_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`] (defaults to `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS * ESCALATION_LEASE_DEADLINE_MULTIPLIER` lease with [`DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS`] retention).
    pub timing_policy: Option<RetentionAndLeasePolicy>,
}

/// Builds valid [`IpcEscalationIdempotencyStoreSelectionParams`].
#[must_use]
pub fn build_ipc_escalation_idempotency_store_selection_params(
    overrides: IpcEscalationIdempotencyStoreSelectionParamsOverrides,
) -> IpcEscalationIdempotencyStoreSelectionParams {
    IpcEscalationIdempotencyStoreSelectionParams {
        idempotency_namespace: overrides
            .idempotency_namespace
            .unwrap_or_else(default_idempotency_namespace),
        timing_policy: overrides.timing_policy.unwrap_or_else(|| {
            default_timing_policy_for_deadline(DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS)
        }),
    }
}

/// Optional field overrides for [`build_ipc_escalation_idempotency_store_selection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcEscalationIdempotencyStoreSelectionOverrides {
    /// Optional replacement holder [`IdempotencyNamespace`] (defaults to [`DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE`]).
    pub idempotency_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`] (defaults to `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS * ESCALATION_LEASE_DEADLINE_MULTIPLIER` lease with [`DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS`] retention).
    pub timing_policy: Option<RetentionAndLeasePolicy>,
}

/// Builds a validated [`IpcEscalationIdempotencyStoreSelection`] through [`IpcEscalationIdempotencyStoreSelection::try_new`].
#[must_use]
pub fn build_ipc_escalation_idempotency_store_selection(
    overrides: IpcEscalationIdempotencyStoreSelectionOverrides,
) -> IpcEscalationIdempotencyStoreSelection {
    let params = build_ipc_escalation_idempotency_store_selection_params(
        IpcEscalationIdempotencyStoreSelectionParamsOverrides {
            idempotency_namespace: overrides.idempotency_namespace,
            timing_policy: overrides.timing_policy,
        },
    );
    IpcEscalationIdempotencyStoreSelection::try_new(params).expect(
        "built IpcEscalationIdempotencyStoreSelectionOverrides satisfy namespace confinement",
    )
}

/// Optional overrides for [`build_ipc_escalation_clock_selection`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcEscalationClockSelectionOverrides {}

/// Builds the canonical [`IpcEscalationClockSelection`] via [`IpcEscalationClockSelection::canonical`].
#[must_use]
pub fn build_ipc_escalation_clock_selection(
    overrides: IpcEscalationClockSelectionOverrides,
) -> IpcEscalationClockSelection {
    let IpcEscalationClockSelectionOverrides {} = overrides;
    IpcEscalationClockSelection::canonical()
}

/// Optional field overrides for [`build_ipc_operator_escalation_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationDeclarationParamsOverrides {
    /// Optional replacement admitted [`IpcOperatorEscalationSettings`] (defaults to [`build_ipc_operator_escalation_settings`]).
    pub settings: Option<IpcOperatorEscalationSettings>,
    /// Optional replacement holder [`IdempotencyNamespace`] (defaults to [`DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE`]).
    pub idempotency_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`] (defaults to `settings.call_deadline_millis() * ESCALATION_LEASE_DEADLINE_MULTIPLIER` lease with [`DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS`] retention).
    pub timing_policy: Option<RetentionAndLeasePolicy>,
}

/// Builds valid [`IpcOperatorEscalationDeclarationParams`].
#[must_use]
pub fn build_ipc_operator_escalation_declaration_params(
    overrides: IpcOperatorEscalationDeclarationParamsOverrides,
) -> IpcOperatorEscalationDeclarationParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides::default())
    });
    let call_deadline_millis = settings.call_deadline_millis();
    IpcOperatorEscalationDeclarationParams {
        settings,
        idempotency_namespace: overrides
            .idempotency_namespace
            .unwrap_or_else(default_idempotency_namespace),
        timing_policy: overrides
            .timing_policy
            .unwrap_or_else(|| default_timing_policy_for_deadline(call_deadline_millis)),
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationDeclarationOverrides {
    /// Optional replacement admitted [`IpcOperatorEscalationSettings`] (defaults to [`build_ipc_operator_escalation_settings`]).
    pub settings: Option<IpcOperatorEscalationSettings>,
    /// Optional replacement holder [`IdempotencyNamespace`] (defaults to [`DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE`]).
    pub idempotency_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`] (defaults to `settings.call_deadline_millis() * ESCALATION_LEASE_DEADLINE_MULTIPLIER` lease with [`DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS`] retention).
    pub timing_policy: Option<RetentionAndLeasePolicy>,
}

/// Builds a validated [`IpcOperatorEscalationDeclaration`] through [`IpcOperatorEscalationDeclaration::try_new`].
#[must_use]
pub fn build_ipc_operator_escalation_declaration(
    overrides: IpcOperatorEscalationDeclarationOverrides,
) -> IpcOperatorEscalationDeclaration {
    let params = build_ipc_operator_escalation_declaration_params(
        IpcOperatorEscalationDeclarationParamsOverrides {
            settings: overrides.settings,
            idempotency_namespace: overrides.idempotency_namespace,
            timing_policy: overrides.timing_policy,
        },
    );
    IpcOperatorEscalationDeclaration::try_new(params).expect(
        "built IpcOperatorEscalationDeclarationOverrides satisfy namespace and lease invariants",
    )
}

/// Optional overrides for [`build_declare_ipc_operator_escalation_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareIpcOperatorEscalationDepsOverrides {}

/// Builds a valid fieldless [`DeclareIpcOperatorEscalationDeps`].
#[must_use]
pub const fn build_declare_ipc_operator_escalation_deps(
    overrides: DeclareIpcOperatorEscalationDepsOverrides,
) -> DeclareIpcOperatorEscalationDeps {
    let DeclareIpcOperatorEscalationDepsOverrides {} = overrides;
    DeclareIpcOperatorEscalationDeps {}
}

/// Optional field overrides for [`build_declare_ipc_operator_escalation_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareIpcOperatorEscalationParamsOverrides {
    /// Optional replacement holder [`IdempotencyNamespace`] (defaults to [`DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE`]).
    pub idempotency_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`] (defaults to `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS * ESCALATION_LEASE_DEADLINE_MULTIPLIER` lease with [`DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS`] retention).
    pub timing_policy: Option<RetentionAndLeasePolicy>,
}

/// Builds valid [`DeclareIpcOperatorEscalationParams`].
#[must_use]
pub fn build_declare_ipc_operator_escalation_params(
    overrides: DeclareIpcOperatorEscalationParamsOverrides,
) -> DeclareIpcOperatorEscalationParams {
    DeclareIpcOperatorEscalationParams {
        idempotency_namespace: overrides
            .idempotency_namespace
            .unwrap_or_else(default_idempotency_namespace),
        timing_policy: overrides.timing_policy.unwrap_or_else(|| {
            default_timing_policy_for_deadline(DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS)
        }),
    }
}

/// Optional field overrides for [`build_declare_ipc_operator_escalation_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareIpcOperatorEscalationSuccessReturnOverrides {
    /// Optional replacement validated [`IpcOperatorEscalationDeclaration`].
    pub declaration: Option<IpcOperatorEscalationDeclaration>,
}

/// Builds a valid [`DeclareIpcOperatorEscalationSuccessReturn`].
#[must_use]
pub fn build_declare_ipc_operator_escalation_success_return(
    overrides: DeclareIpcOperatorEscalationSuccessReturnOverrides,
) -> DeclareIpcOperatorEscalationSuccessReturn {
    DeclareIpcOperatorEscalationSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ipc_operator_escalation_declaration(
                IpcOperatorEscalationDeclarationOverrides::default(),
            )
        }),
    }
}

/// Production-typed function mock implementing [`DeclareIpcOperatorEscalationFn`] and returning built defaults.
pub fn mock_declare_ipc_operator_escalation(
    _deps: &DeclareIpcOperatorEscalationDeps,
    _params: DeclareIpcOperatorEscalationParams,
    _payload: IpcOperatorEscalationSettings,
) -> DeclareIpcOperatorEscalationReturn {
    Ok(build_declare_ipc_operator_escalation_success_return(
        DeclareIpcOperatorEscalationSuccessReturnOverrides::default(),
    ))
}

const _: DeclareIpcOperatorEscalationFn = mock_declare_ipc_operator_escalation;
