//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed standalone function mock [`mock_run_firewall_port_contract`] for [`super`].

use std::fmt::{Debug, Formatter};
use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsOverrides, build_idempotency_store_declaration,
    build_idempotency_store_plan_params,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    build_idempotency_store_substitute_subject_factory,
};

use crate::declaration::{
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParamsOverrides,
    build_firewall_member_declaration,
};
use crate::reconcile::{
    FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    build_firewall_reconcile_fingerprint_context,
};

use super::interface::{
    AdvanceFirewallSubstituteClockParams, AdvanceFirewallSubstituteClockPayload,
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallPortSubstitute,
    FirewallPortSubstituteConstructorParams, FirewallSubstituteClockAdvanced,
    FirewallSubstituteFromFactoryParams, FirewallSubstituteState,
    FirewallSubstituteStateTransitioned, FirewallSubstituteSubjectFactory,
    FirewallSubstituteSubjectFactoryConstructorParams, OverrideSubstituteHandleStateParams,
    OverrideSubstituteHandleStatePayload, TransitionFirewallSubstituteStateParams,
    TransitionFirewallSubstituteStatePayload,
};

pub use super::mock_contract::{
    FirewallClockFailureDetailOverrides, FirewallPortContractDepsOverrides,
    FirewallPortContractFailureDetailOverrides, FirewallPortContractParamsOverrides,
    FirewallPortContractPayloadOverrides, FirewallPortContractSuccessReturnOverrides,
    FirewallSubjectFailureDetailOverrides, FirewallUnexpectedCallErrorDetailOverrides,
    FirewallUnexpectedReconcileErrorDetailOverrides, PrepareFirewallContractSubjectParamsOverrides,
    PrepareFirewallContractSubjectPayloadOverrides, PreparedFirewallContractSubjectOverrides,
    build_firewall_clock_failure_detail, build_firewall_port_contract_deps,
    build_firewall_port_contract_failure_detail, build_firewall_port_contract_params,
    build_firewall_port_contract_payload, build_firewall_port_contract_success_return,
    build_firewall_subject_failure_detail, build_firewall_unexpected_call_error_detail,
    build_firewall_unexpected_reconcile_error_detail,
    build_prepare_firewall_contract_subject_params,
    build_prepare_firewall_contract_subject_payload, build_prepared_firewall_contract_subject,
    mock_run_firewall_port_contract,
};
pub use super::mock_control::{
    FirewallSubstituteRuleSnapshotOverrides, FirewallSubstituteSnapshotOverrides,
    InspectFirewallSubstituteSnapshotParamsOverrides,
    InspectFirewallSubstituteSnapshotPayloadOverrides, SeedFirewallHostRuleParamsOverrides,
    SeedFirewallHostRulePayloadOverrides, StageFirewallInFlightSpecParamsOverrides,
    StageFirewallInFlightSpecPayloadOverrides, build_firewall_substitute_rule_snapshot,
    build_firewall_substitute_snapshot, build_inspect_firewall_substitute_snapshot_params,
    build_inspect_firewall_substitute_snapshot_payload, build_seed_firewall_host_rule_params,
    build_seed_firewall_host_rule_payload, build_stage_firewall_in_flight_spec_params,
    build_stage_firewall_in_flight_spec_payload,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000_u64;
const DEFAULT_WRAPPING_KEY_FILL_BYTE: u8 = 0x5A_u8;

pub(super) fn build_default_store_wrapping_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_WRAPPING_KEY_FILL_BYTE;
            FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES
        ]),
    })
}

/// Optional field overrides for [`build_firewall_port_substitute_constructor_params`] and [`build_firewall_port_substitute`].
#[derive(Clone, Default)]
pub struct FirewallPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`FirewallMemberDeclaration`].
    pub declaration: Option<FirewallMemberDeclaration>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement [`FirewallReconcileFingerprintContext`].
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
    /// Optional replacement initial [`FirewallSubstituteState`].
    pub initial_state: Option<FirewallSubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

impl Debug for FirewallPortSubstituteConstructorParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPortSubstituteConstructorParamsOverrides")
            .field("declaration", &self.declaration)
            .field("store_identifier", &self.store_identifier)
            .field("store_plan_params", &self.store_plan_params)
            .field("fingerprint_context", &self.fingerprint_context)
            .field("initial_state", &self.initial_state)
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish()
    }
}

/// Builds valid [`FirewallPortSubstituteConstructorParams`], taking handed `idempotency_store` ahead of `overrides`.
#[must_use]
pub fn build_firewall_port_substitute_constructor_params(
    idempotency_store: IdempotencyStoreCallDeps,
    overrides: FirewallPortSubstituteConstructorParamsOverrides,
) -> FirewallPortSubstituteConstructorParams {
    FirewallPortSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        idempotency_store,
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides.store_plan_params.unwrap_or_else(|| {
            build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
        }),
        fingerprint_context: overrides.fingerprint_context.unwrap_or_else(|| {
            build_firewall_reconcile_fingerprint_context(
                FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
            )
        }),
        initial_state: overrides
            .initial_state
            .unwrap_or(FirewallSubstituteState::Healthy),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
    }
}

/// Builds a real stateful [`FirewallPortSubstitute`] from handed `idempotency_store` and `overrides`.
#[must_use]
pub fn build_firewall_port_substitute(
    idempotency_store: IdempotencyStoreCallDeps,
    overrides: FirewallPortSubstituteConstructorParamsOverrides,
) -> FirewallPortSubstitute {
    let params = build_firewall_port_substitute_constructor_params(idempotency_store, overrides);
    match FirewallPortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let factory = build_firewall_substitute_subject_factory(Default::default());
            FirewallPortSubstitute::from_subject_factory(FirewallSubstituteFromFactoryParams {
                initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
                factory,
                initial_state: FirewallSubstituteState::Healthy,
            })
        }
    }
}

/// Optional field overrides for [`build_firewall_substitute_subject_factory_constructor_params`] and [`build_firewall_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`FirewallMemberDeclaration`].
    pub declaration: Option<FirewallMemberDeclaration>,
    /// Optional replacement [`IdempotencyStoreDeclaration`].
    pub store_declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement [`FirewallReconcileFingerprintContext`].
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub store_wrapping_key: Option<SecretWrapper>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
}

impl Debug for FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallSubstituteSubjectFactoryConstructorParamsOverrides")
            .field("declaration", &self.declaration)
            .field("store_declaration", &self.store_declaration)
            .field("store_plan_params", &self.store_plan_params)
            .field("fingerprint_context", &self.fingerprint_context)
            .field(
                "store_wrapping_key_form",
                &self
                    .store_wrapping_key
                    .as_ref()
                    .map(SecretWrapper::form_descriptor),
            )
            .field(
                "default_initial_unix_millis",
                &self.default_initial_unix_millis,
            )
            .finish()
    }
}

/// Builds valid [`FirewallSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_firewall_substitute_subject_factory_constructor_params(
    overrides: FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
) -> FirewallSubstituteSubjectFactoryConstructorParams {
    FirewallSubstituteSubjectFactoryConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        store_declaration: overrides
            .store_declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        store_plan_params: overrides.store_plan_params.unwrap_or_else(|| {
            build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
        }),
        fingerprint_context: overrides.fingerprint_context.unwrap_or_else(|| {
            build_firewall_reconcile_fingerprint_context(
                FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
            )
        }),
        store_wrapping_key: overrides
            .store_wrapping_key
            .unwrap_or_else(build_default_store_wrapping_key),
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
    }
}

/// Builds a real validated [`FirewallSubstituteSubjectFactory`] from valid overrides.
#[must_use]
pub fn build_firewall_substitute_subject_factory(
    overrides: FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
) -> FirewallSubstituteSubjectFactory {
    let params = build_firewall_substitute_subject_factory_constructor_params(overrides);
    match FirewallSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => {
            let store_declaration = build_idempotency_store_declaration(Default::default());
            let store_wrapping_key = build_default_store_wrapping_key();
            let store_factory = build_idempotency_store_substitute_subject_factory(
                IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                    declaration: Some(store_declaration.clone()),
                    default_initial_unix_millis: Some(DEFAULT_INITIAL_UNIX_MILLIS),
                    wrapping_key: Some(store_wrapping_key.clone()),
                },
            );
            FirewallSubstituteSubjectFactory {
                declaration: build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides::default(),
                ),
                store_declaration,
                store_plan_params: build_idempotency_store_plan_params(
                    IdempotencyStorePlanParamsOverrides::default(),
                ),
                fingerprint_context: build_firewall_reconcile_fingerprint_context(
                    FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
                ),
                store_wrapping_key,
                default_initial_unix_millis: store_factory.default_initial_nonzero_unix_millis(),
                store_factory,
            }
        }
    }
}

/// Optional field overrides for [`build_firewall_substitute_from_factory_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FirewallSubstituteFromFactoryParamsOverrides {
    /// Optional replacement validated [`FirewallSubstituteSubjectFactory`].
    pub factory: Option<FirewallSubstituteSubjectFactory>,
    /// Optional replacement initial [`FirewallSubstituteState`].
    pub initial_state: Option<FirewallSubstituteState>,
    /// Optional replacement `NonZeroU64` `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
}

impl Debug for FirewallSubstituteFromFactoryParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallSubstituteFromFactoryParamsOverrides")
            .field("factory", &self.factory)
            .field("initial_state", &self.initial_state)
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish()
    }
}

/// Builds valid [`FirewallSubstituteFromFactoryParams`].
#[must_use]
pub fn build_firewall_substitute_from_factory_params(
    overrides: FirewallSubstituteFromFactoryParamsOverrides,
) -> FirewallSubstituteFromFactoryParams {
    let factory = overrides
        .factory
        .unwrap_or_else(|| build_firewall_substitute_subject_factory(Default::default()));
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    FirewallSubstituteFromFactoryParams {
        factory,
        initial_state: overrides
            .initial_state
            .unwrap_or(FirewallSubstituteState::Healthy),
        initial_unix_millis,
    }
}

/// Optional field overrides for [`build_override_substitute_handle_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OverrideSubstituteHandleStateParamsOverrides {
    /// Optional explicit `Option<FirewallSubstituteState>` override.
    pub state_override: Option<Option<FirewallSubstituteState>>,
}

/// Builds valid [`OverrideSubstituteHandleStateParams`].
#[must_use]
pub const fn build_override_substitute_handle_state_params(
    overrides: OverrideSubstituteHandleStateParamsOverrides,
) -> OverrideSubstituteHandleStateParams {
    OverrideSubstituteHandleStateParams {
        state_override: match overrides.state_override {
            Some(value) => value,
            None => Some(FirewallSubstituteState::Healthy),
        },
    }
}

/// Fieldless overrides struct for [`build_override_substitute_handle_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OverrideSubstituteHandleStatePayloadOverrides;

/// Builds valid [`OverrideSubstituteHandleStatePayload`].
#[must_use]
pub const fn build_override_substitute_handle_state_payload(
    _overrides: OverrideSubstituteHandleStatePayloadOverrides,
) -> OverrideSubstituteHandleStatePayload {
    OverrideSubstituteHandleStatePayload
}

/// Optional field overrides for [`build_transition_firewall_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionFirewallSubstituteStateParamsOverrides {
    /// Optional replacement target [`FirewallSubstituteState`].
    pub target_state: Option<FirewallSubstituteState>,
}

/// Builds valid [`TransitionFirewallSubstituteStateParams`].
#[must_use]
pub const fn build_transition_firewall_substitute_state_params(
    overrides: TransitionFirewallSubstituteStateParamsOverrides,
) -> TransitionFirewallSubstituteStateParams {
    TransitionFirewallSubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => FirewallSubstituteState::Healthy,
        },
    }
}

/// Fieldless overrides struct for [`build_transition_firewall_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionFirewallSubstituteStatePayloadOverrides;

/// Builds valid [`TransitionFirewallSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_firewall_substitute_state_payload(
    _overrides: TransitionFirewallSubstituteStatePayloadOverrides,
) -> TransitionFirewallSubstituteStatePayload {
    TransitionFirewallSubstituteStatePayload
}

/// Optional field overrides for [`build_firewall_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallSubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<FirewallSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<FirewallSubstituteState>,
}

/// Builds valid [`FirewallSubstituteStateTransitioned`].
#[must_use]
pub const fn build_firewall_substitute_state_transitioned(
    overrides: FirewallSubstituteStateTransitionedOverrides,
) -> FirewallSubstituteStateTransitioned {
    FirewallSubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => FirewallSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => FirewallSubstituteState::PortMappingGatewayUnavailable,
        },
    }
}

/// Optional field overrides for [`build_advance_firewall_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceFirewallSubstituteClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceFirewallSubstituteClockParams`].
#[must_use]
pub const fn build_advance_firewall_substitute_clock_params(
    overrides: AdvanceFirewallSubstituteClockParamsOverrides,
) -> AdvanceFirewallSubstituteClockParams {
    AdvanceFirewallSubstituteClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Fieldless overrides struct for [`build_advance_firewall_substitute_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceFirewallSubstituteClockPayloadOverrides;

/// Builds valid [`AdvanceFirewallSubstituteClockPayload`].
#[must_use]
pub const fn build_advance_firewall_substitute_clock_payload(
    _overrides: AdvanceFirewallSubstituteClockPayloadOverrides,
) -> AdvanceFirewallSubstituteClockPayload {
    AdvanceFirewallSubstituteClockPayload
}

/// Optional field overrides for [`build_firewall_substitute_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallSubstituteClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`FirewallSubstituteClockAdvanced`].
#[must_use]
pub const fn build_firewall_substitute_clock_advanced(
    overrides: FirewallSubstituteClockAdvancedOverrides,
) -> FirewallSubstituteClockAdvanced {
    let previous_unix_millis = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_INITIAL_UNIX_MILLIS,
    };
    let current_unix_millis = match overrides.current_unix_millis {
        Some(ts) => ts,
        None => previous_unix_millis.saturating_add(DEFAULT_CLOCK_DELTA_MILLIS),
    };
    FirewallSubstituteClockAdvanced {
        previous_unix_millis,
        current_unix_millis,
    }
}
