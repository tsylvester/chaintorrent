//! Reusable `test-support` `Overrides` structs, `build_*` builders, and production-typed function mock [`mock_run_idempotency_store_port_contract`] for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::declaration::{
    IdempotencyNamespace, IdempotencyStoreDeclaration, build_idempotency_namespace,
    build_idempotency_store_declaration,
};

use super::interface::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStoreSubstituteSnapshot,
    IdempotencyStoreSubstituteState, IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, InspectSubstituteSnapshotParams,
    InspectSubstituteSnapshotPayload, SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
    ScopeSubstituteNamespaceParams, ScopeSubstituteNamespacePayload, SubstituteClockAdvanced,
    SubstituteFromFactoryParams, SubstituteStateTransitioned, TransitionSubstituteStateParams,
    TransitionSubstituteStatePayload,
};

pub use super::mock_contract::{
    AdvancePortContractClockParamsOverrides, AdvancePortContractClockPayloadOverrides,
    IdempotencyStorePortContractReportOverrides, IdempotencyStorePortContractRunnerDepsOverrides,
    IdempotencyStorePortContractRunnerParamsOverrides,
    IdempotencyStorePortContractRunnerPayloadOverrides, PreparePortContractSubjectParamsOverrides,
    PreparePortContractSubjectPayloadOverrides, PreparedPortContractSubjectOverrides,
    build_advance_port_contract_clock_params, build_advance_port_contract_clock_payload,
    build_idempotency_store_port_contract_report,
    build_idempotency_store_port_contract_runner_deps,
    build_idempotency_store_port_contract_runner_params,
    build_idempotency_store_port_contract_runner_payload,
    build_prepare_port_contract_subject_params, build_prepare_port_contract_subject_payload,
    build_prepared_port_contract_subject, mock_run_idempotency_store_port_contract,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000_u64;
const DEFAULT_WRAPPING_KEY_FILL_BYTE: u8 = 0x5A_u8;

pub(super) fn build_default_wrapping_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_WRAPPING_KEY_FILL_BYTE;
            SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES
        ]),
    })
}

/// Optional field overrides for [`build_idempotency_store_port_substitute_constructor_params`] and [`build_idempotency_store_port_substitute`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IdempotencyStorePortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyStoreDeclaration`].
    pub declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional replacement initial [`IdempotencyStoreSubstituteState`].
    pub initial_state: Option<IdempotencyStoreSubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub wrapping_key: Option<SecretWrapper>,
    /// Optional explicit `Option<IdempotencyNamespace>` confining the handle.
    pub confined_namespace: Option<Option<IdempotencyNamespace>>,
}

/// Builds valid [`IdempotencyStorePortSubstituteConstructorParams`].
#[must_use]
pub fn build_idempotency_store_port_substitute_constructor_params(
    overrides: IdempotencyStorePortSubstituteConstructorParamsOverrides,
) -> IdempotencyStorePortSubstituteConstructorParams {
    IdempotencyStorePortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        initial_state: overrides
            .initial_state
            .unwrap_or(IdempotencyStoreSubstituteState::Healthy),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        wrapping_key: overrides
            .wrapping_key
            .unwrap_or_else(build_default_wrapping_key),
        confined_namespace: overrides.confined_namespace.unwrap_or(None),
    }
}

/// Builds a real stateful [`IdempotencyStorePortSubstitute`] from valid overrides.
#[must_use]
pub fn build_idempotency_store_port_substitute(
    overrides: IdempotencyStorePortSubstituteConstructorParamsOverrides,
) -> IdempotencyStorePortSubstitute {
    let params = build_idempotency_store_port_substitute_constructor_params(overrides);
    match IdempotencyStorePortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let factory = build_idempotency_store_substitute_subject_factory(Default::default());
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
                factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                confined_namespace: None,
            })
        }
    }
}

/// Optional field overrides for [`build_idempotency_store_substitute_subject_factory_constructor_params`] and [`build_idempotency_store_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyStoreDeclaration`].
    pub declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub wrapping_key: Option<SecretWrapper>,
}

/// Builds valid [`IdempotencyStoreSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_idempotency_store_substitute_subject_factory_constructor_params(
    overrides: IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
) -> IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        wrapping_key: overrides
            .wrapping_key
            .unwrap_or_else(build_default_wrapping_key),
    }
}

/// Builds a real validated [`IdempotencyStoreSubstituteSubjectFactory`] from valid overrides.
#[must_use]
pub fn build_idempotency_store_substitute_subject_factory(
    overrides: IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
) -> IdempotencyStoreSubstituteSubjectFactory {
    let params = build_idempotency_store_substitute_subject_factory_constructor_params(overrides);
    match IdempotencyStoreSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => IdempotencyStoreSubstituteSubjectFactory {
            declaration: build_idempotency_store_declaration(Default::default()),
            default_initial_unix_millis: NonZeroU64::MIN,
            wrapping_key: build_default_wrapping_key(),
        },
    }
}

/// Optional field overrides for [`build_substitute_from_factory_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SubstituteFromFactoryParamsOverrides {
    /// Optional replacement validated [`IdempotencyStoreSubstituteSubjectFactory`].
    pub factory: Option<IdempotencyStoreSubstituteSubjectFactory>,
    /// Optional replacement initial [`IdempotencyStoreSubstituteState`].
    pub initial_state: Option<IdempotencyStoreSubstituteState>,
    /// Optional replacement `NonZeroU64` `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
    /// Optional explicit `Option<IdempotencyNamespace>` confining the handle.
    pub confined_namespace: Option<Option<IdempotencyNamespace>>,
}

/// Builds valid [`SubstituteFromFactoryParams`].
#[must_use]
pub fn build_substitute_from_factory_params(
    overrides: SubstituteFromFactoryParamsOverrides,
) -> SubstituteFromFactoryParams {
    let factory = overrides
        .factory
        .unwrap_or_else(|| build_idempotency_store_substitute_subject_factory(Default::default()));
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    SubstituteFromFactoryParams {
        factory,
        initial_state: overrides
            .initial_state
            .unwrap_or(IdempotencyStoreSubstituteState::Healthy),
        initial_unix_millis,
        confined_namespace: overrides.confined_namespace.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_scope_substitute_namespace_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeSubstituteNamespaceParamsOverrides {
    /// Optional replacement confining [`IdempotencyNamespace`].
    pub confined_namespace: Option<IdempotencyNamespace>,
}

/// Builds valid [`ScopeSubstituteNamespaceParams`].
#[must_use]
pub fn build_scope_substitute_namespace_params(
    overrides: ScopeSubstituteNamespaceParamsOverrides,
) -> ScopeSubstituteNamespaceParams {
    ScopeSubstituteNamespaceParams {
        confined_namespace: overrides
            .confined_namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
    }
}

/// Optional field overrides for [`build_scope_substitute_namespace_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeSubstituteNamespacePayloadOverrides;

/// Builds valid [`ScopeSubstituteNamespacePayload`].
#[must_use]
pub const fn build_scope_substitute_namespace_payload(
    _overrides: ScopeSubstituteNamespacePayloadOverrides,
) -> ScopeSubstituteNamespacePayload {
    ScopeSubstituteNamespacePayload
}

/// Optional field overrides for [`build_transition_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionSubstituteStateParamsOverrides {
    /// Optional replacement target [`IdempotencyStoreSubstituteState`].
    pub target_state: Option<IdempotencyStoreSubstituteState>,
}

/// Builds valid [`TransitionSubstituteStateParams`].
#[must_use]
pub const fn build_transition_substitute_state_params(
    overrides: TransitionSubstituteStateParamsOverrides,
) -> TransitionSubstituteStateParams {
    TransitionSubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => IdempotencyStoreSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionSubstituteStatePayloadOverrides;

/// Builds valid [`TransitionSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_substitute_state_payload(
    _overrides: TransitionSubstituteStatePayloadOverrides,
) -> TransitionSubstituteStatePayload {
    TransitionSubstituteStatePayload
}

/// Optional field overrides for [`build_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<IdempotencyStoreSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<IdempotencyStoreSubstituteState>,
}

/// Builds valid [`SubstituteStateTransitioned`].
#[must_use]
pub const fn build_substitute_state_transitioned(
    overrides: SubstituteStateTransitionedOverrides,
) -> SubstituteStateTransitioned {
    SubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => IdempotencyStoreSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => IdempotencyStoreSubstituteState::PreCustodyUnavailable,
        },
    }
}

/// Optional field overrides for [`build_advance_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceSubstituteClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceSubstituteClockParams`].
#[must_use]
pub const fn build_advance_substitute_clock_params(
    overrides: AdvanceSubstituteClockParamsOverrides,
) -> AdvanceSubstituteClockParams {
    AdvanceSubstituteClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_substitute_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceSubstituteClockPayloadOverrides;

/// Builds valid [`AdvanceSubstituteClockPayload`].
#[must_use]
pub const fn build_advance_substitute_clock_payload(
    _overrides: AdvanceSubstituteClockPayloadOverrides,
) -> AdvanceSubstituteClockPayload {
    AdvanceSubstituteClockPayload
}

/// Optional field overrides for [`build_substitute_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubstituteClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`SubstituteClockAdvanced`].
#[must_use]
pub const fn build_substitute_clock_advanced(
    overrides: SubstituteClockAdvancedOverrides,
) -> SubstituteClockAdvanced {
    let previous_unix_millis = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_INITIAL_UNIX_MILLIS,
    };
    let current_unix_millis = match overrides.current_unix_millis {
        Some(ts) => ts,
        None => previous_unix_millis.saturating_add(DEFAULT_CLOCK_DELTA_MILLIS),
    };
    SubstituteClockAdvanced {
        previous_unix_millis,
        current_unix_millis,
    }
}

/// Optional field overrides for [`build_inspect_substitute_snapshot_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSubstituteSnapshotParamsOverrides {
    /// Optional explicit `Option<IdempotencyNamespace>` namespace filter.
    pub namespace_filter: Option<Option<IdempotencyNamespace>>,
}

/// Builds valid [`InspectSubstituteSnapshotParams`].
#[must_use]
pub fn build_inspect_substitute_snapshot_params(
    overrides: InspectSubstituteSnapshotParamsOverrides,
) -> InspectSubstituteSnapshotParams {
    InspectSubstituteSnapshotParams {
        namespace_filter: overrides.namespace_filter.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_inspect_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectSubstituteSnapshotPayloadOverrides;

/// Builds valid [`InspectSubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_substitute_snapshot_payload(
    _overrides: InspectSubstituteSnapshotPayloadOverrides,
) -> InspectSubstituteSnapshotPayload {
    InspectSubstituteSnapshotPayload
}

/// Optional field overrides for [`build_idempotency_store_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreSubstituteSnapshotOverrides {
    /// Optional replacement [`IdempotencyStoreDeclaration`].
    pub declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional explicit `Option<IdempotencyNamespace>` confining namespace.
    pub confined_namespace: Option<Option<IdempotencyNamespace>>,
    /// Optional replacement `active_state`.
    pub active_state: Option<IdempotencyStoreSubstituteState>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `active_encrypted_custody_slot_count`.
    pub active_encrypted_custody_slot_count: Option<u32>,
    /// Optional replacement `erased_encrypted_custody_slot_count`.
    pub erased_encrypted_custody_slot_count: Option<u32>,
    /// Optional replacement `stage_record_count`.
    pub stage_record_count: Option<usize>,
    /// Optional replacement `saga_record_count`.
    pub saga_record_count: Option<usize>,
}

/// Builds valid [`IdempotencyStoreSubstituteSnapshot`].
#[must_use]
pub fn build_idempotency_store_substitute_snapshot(
    overrides: IdempotencyStoreSubstituteSnapshotOverrides,
) -> IdempotencyStoreSubstituteSnapshot {
    IdempotencyStoreSubstituteSnapshot {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        confined_namespace: overrides.confined_namespace.unwrap_or(None),
        active_state: overrides
            .active_state
            .unwrap_or(IdempotencyStoreSubstituteState::Healthy),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        active_encrypted_custody_slot_count: overrides
            .active_encrypted_custody_slot_count
            .unwrap_or(0_u32),
        erased_encrypted_custody_slot_count: overrides
            .erased_encrypted_custody_slot_count
            .unwrap_or(0_u32),
        stage_record_count: overrides.stage_record_count.unwrap_or(0_usize),
        saga_record_count: overrides.saga_record_count.unwrap_or(0_usize),
    }
}
