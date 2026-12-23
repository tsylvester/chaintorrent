//! Reusable `test-support` owned-object `Option`-override builders and deterministic local IPC port-contract subject harness for [`super`] (`XA-03`, `XA-04`, `RO-05`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
    DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use operator_escalation_port::declaration::OperatorEscalationMemberDeclaration;
use operator_escalation_port::reconcile::{
    EscalationDigestKeyMaterial, EscalationDigestKeyMaterialOverrides,
    build_escalation_digest_key_material,
};

use crate::declaration::{
    IpcOperatorEscalationDeclaration, IpcOperatorEscalationDeclarationOverrides,
    build_ipc_operator_escalation_declaration,
};

use super::interface::{
    IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterConstructorParams,
};

pub use super::mock_contract::{
    IpcOperatorEscalationAdapterFaultController, IpcOperatorEscalationAdapterSubjectFactory,
};

fn build_default_idempotency_store_call_deps() -> IdempotencyStoreCallDeps {
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            ..Default::default()
        },
    );
    let registered = build_idempotency_store_registered_member(
        Arc::new(store_sub),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_decl),
        },
    );
    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            registered,
        )])),
    })
}

fn build_default_clock_call_deps() -> CallClockDeps {
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
        accepted_request_forms: BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect(
        "canonical read-only OsClock declaration must admit WallClockSample and MonotonicSample",
    );
    let clock_sub = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: clock_decl.clone(),
        initial_service_state: ClockSubstituteServiceState::Operational,
        initial_wall_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
        initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis: 0_u64,
        couple_retry_wait_to_wall_clock: false,
        queued_faults: Vec::new(),
    })
    .expect("default ClockPortSubstitute constructor params must satisfy invariants");
    CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(clock_sub),
            },
        )]),
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_adapter_constructor_params`] and [`build_ipc_operator_escalation_adapter`] (`Default`, secret-free `Debug`).
#[derive(Default)]
pub struct IpcOperatorEscalationAdapterConstructorParamsOverrides {
    /// Optional replacement settings-bound adapter declaration (defaults to [`build_ipc_operator_escalation_declaration`]).
    pub declaration: Option<IpcOperatorEscalationDeclaration>,
    /// Optional explicit `Option<OperatorEscalationMemberDeclaration>` override (defaults to `None`).
    pub member_declaration_override: Option<Option<OperatorEscalationMemberDeclaration>>,
    /// Optional replacement keyed-digest witness material (defaults to [`build_escalation_digest_key_material`]).
    pub digest_witness: Option<EscalationDigestKeyMaterial>,
    /// Optional replacement wired `idempotency-store-port/call` collaborator table (defaults to stateful `IdempotencyStorePortSubstitute`).
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement wired `clock-port/call` collaborator table (defaults to stateful `ClockPortSubstitute`).
    pub clock: Option<CallClockDeps>,
}

impl fmt::Debug for IpcOperatorEscalationAdapterConstructorParamsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcOperatorEscalationAdapterConstructorParamsOverrides")
            .field("has_declaration", &self.declaration.is_some())
            .field(
                "has_member_declaration_override",
                &self.member_declaration_override.is_some(),
            )
            .field("has_digest_witness", &self.digest_witness.is_some())
            .field("has_idempotency_store", &self.idempotency_store.is_some())
            .field("has_clock", &self.clock.is_some())
            .finish()
    }
}

/// Builds valid [`IpcOperatorEscalationAdapterConstructorParams`] wiring default `IdempotencyStorePortSubstitute` and `ClockPortSubstitute` collaborators.
#[must_use]
pub fn build_ipc_operator_escalation_adapter_constructor_params(
    overrides: IpcOperatorEscalationAdapterConstructorParamsOverrides,
) -> IpcOperatorEscalationAdapterConstructorParams {
    IpcOperatorEscalationAdapterConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ipc_operator_escalation_declaration(
                IpcOperatorEscalationDeclarationOverrides::default(),
            )
        }),
        member_declaration_override: overrides.member_declaration_override.unwrap_or(None),
        digest_witness: overrides.digest_witness.unwrap_or_else(|| {
            build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides::default())
        }),
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(build_default_idempotency_store_call_deps),
        clock: overrides
            .clock
            .unwrap_or_else(build_default_clock_call_deps),
    }
}

/// Builds a validated [`IpcOperatorEscalationAdapter`] through [`IpcOperatorEscalationAdapter::try_new`].
#[must_use]
pub fn build_ipc_operator_escalation_adapter(
    overrides: IpcOperatorEscalationAdapterConstructorParamsOverrides,
) -> IpcOperatorEscalationAdapter {
    let params = build_ipc_operator_escalation_adapter_constructor_params(overrides);
    IpcOperatorEscalationAdapter::try_new(params)
        .expect("built IpcOperatorEscalationAdapterConstructorParamsOverrides satisfy adapter setup invariants")
}
