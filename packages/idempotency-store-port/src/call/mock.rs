//! Reusable `test-support` builders, `mock_call_idempotency_store`, and producer/consumer contract test runner re-exports for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use crate::acceptance::{
    IdempotencyStoreAcceptancePayloadOverrides, IdempotencyStoreOperationSlotForms,
    build_idempotency_store_acceptance_payload, build_idempotency_store_operation_slot_forms,
};
use crate::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    build_idempotency_store_declaration, build_idempotency_store_plan_params,
};
use crate::port::{
    IdempotencyStorePayload, IdempotencyStorePayloadOverrides, build_idempotency_store_payload,
};

use super::interface::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreMemberMap, IdempotencyStoreRegisteredMember,
    SharedIdempotencyStorePort,
};

pub use super::mock_consumer_contract::run_idempotency_store_consumer_contract;
pub use super::mock_contract_types::{
    IdempotencyStoreContractReportOverrides, IdempotencyStoreContractRunnerDepsOverrides,
    IdempotencyStoreContractRunnerParamsOverrides, IdempotencyStoreContractRunnerPayloadOverrides,
    PrepareRegisteredMemberParamsOverrides, PrepareRegisteredMemberPayloadOverrides,
    build_idempotency_store_contract_report, build_idempotency_store_contract_runner_deps,
    build_idempotency_store_contract_runner_params,
    build_idempotency_store_contract_runner_payload, build_prepare_registered_member_params,
    build_prepare_registered_member_payload, mock_run_idempotency_store_consumer_contract,
    mock_run_idempotency_store_producer_contract,
};
pub use super::mock_function::mock_call_idempotency_store;
pub use super::mock_producer_contract::run_idempotency_store_producer_contract;

/// Optional field overrides for [`build_idempotency_store_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreRegisteredMemberOverrides {
    /// Optional replacement [`IdempotencyStoreDeclaration`].
    pub declaration: Option<IdempotencyStoreDeclaration>,
}

/// Builds a valid [`IdempotencyStoreRegisteredMember`] taking handed `port` ahead of `overrides` in field order.
#[must_use]
pub fn build_idempotency_store_registered_member(
    port: SharedIdempotencyStorePort,
    overrides: IdempotencyStoreRegisteredMemberOverrides,
) -> IdempotencyStoreRegisteredMember {
    IdempotencyStoreRegisteredMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_idempotency_store_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct IdempotencyStoreCallDepsOverrides {
    /// Optional replacement [`IdempotencyStoreMemberMap`].
    pub members: Option<IdempotencyStoreMemberMap>,
}

/// Builds a valid [`IdempotencyStoreCallDeps`] defaulting `members` to an empty [`std::collections::BTreeMap`].
#[must_use]
pub fn build_idempotency_store_call_deps(
    overrides: IdempotencyStoreCallDepsOverrides,
) -> IdempotencyStoreCallDeps {
    IdempotencyStoreCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_idempotency_store_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreCallParamsOverrides {
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds a valid [`IdempotencyStoreCallParams`].
#[must_use]
pub fn build_idempotency_store_call_params(
    overrides: IdempotencyStoreCallParamsOverrides,
) -> IdempotencyStoreCallParams {
    IdempotencyStoreCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_idempotency_store_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_idempotency_call_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyCallExecutionContextOverrides {
    /// Optional replacement enclosing [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement `call_started_at_unix_millis`.
    pub call_started_at_unix_millis: Option<u64>,
}

/// Builds a valid [`IdempotencyCallExecutionContext`] with nonzero `call_started_at_unix_millis`.
#[must_use]
pub fn build_idempotency_call_execution_context(
    overrides: IdempotencyCallExecutionContextOverrides,
) -> IdempotencyCallExecutionContext {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    let call_started_at_unix_millis = overrides
        .call_started_at_unix_millis
        .unwrap_or_else(|| run_key.issued_at_unix_millis());
    IdempotencyCallExecutionContext {
        run_key,
        call_started_at_unix_millis,
    }
}

/// Optional field overrides for [`build_idempotency_store_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreCallPayloadOverrides {
    /// Optional replacement [`IdempotencyCallExecutionContext`].
    pub execution_context: Option<IdempotencyCallExecutionContext>,
    /// Optional replacement [`IdempotencyStoreOperationSlotForms`].
    pub operation_slots: Option<IdempotencyStoreOperationSlotForms>,
    /// Optional replacement move-only [`IdempotencyStorePayload`].
    pub store_payload: Option<IdempotencyStorePayload>,
}

/// Builds a valid move-only [`IdempotencyStoreCallPayload`], aligning unspecified `operation_slots`, `store_payload.input_form`, and `store_payload.input`.
#[must_use]
pub fn build_idempotency_store_call_payload(
    overrides: IdempotencyStoreCallPayloadOverrides,
) -> IdempotencyStoreCallPayload {
    let execution_context = overrides
        .execution_context
        .unwrap_or_else(|| build_idempotency_call_execution_context(Default::default()));
    let (operation_slots, store_payload) =
        match (overrides.operation_slots, overrides.store_payload) {
            (Some(operation_slots), Some(store_payload)) => (operation_slots, store_payload),
            (Some(operation_slots), None) => {
                let input_form = operation_slots.to_input_form();
                let store_payload =
                    build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                        input_form: Some(input_form),
                        input: None,
                    });
                (operation_slots, store_payload)
            }
            (None, Some(store_payload)) => {
                let acceptance = build_idempotency_store_acceptance_payload(
                    IdempotencyStoreAcceptancePayloadOverrides {
                        input_form: Some(store_payload.input_form.clone()),
                        operation_slots: None,
                    },
                );
                (acceptance.operation_slots, store_payload)
            }
            (None, None) => {
                let operation_slots =
                    build_idempotency_store_operation_slot_forms(Default::default());
                let input_form = operation_slots.to_input_form();
                let store_payload =
                    build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                        input_form: Some(input_form),
                        input: None,
                    });
                (operation_slots, store_payload)
            }
        };
    IdempotencyStoreCallPayload {
        execution_context,
        operation_slots,
        store_payload,
    }
}
