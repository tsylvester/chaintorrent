//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and production-typed function mock [`mock_run_credential_store_port_contract`] for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallParamsOverrides,
    build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, build_idempotency_namespace, build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    build_idempotency_store_port_substitute, build_idempotency_store_substitute_subject_factory,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope, CredentialStoreIdentifier,
    build_credential_store_declaration, build_credential_store_holder_scope,
};

use super::interface::{
    AdvanceCredentialStoreSubstituteClockParams, AdvanceCredentialStoreSubstituteClockPayload,
    CredentialStorePortSubstitute, CredentialStorePortSubstituteConstructorParams,
    CredentialStoreSubstituteClockAdvanced, CredentialStoreSubstituteFromFactoryParams,
    CredentialStoreSubstituteSnapshot, CredentialStoreSubstituteState,
    CredentialStoreSubstituteStateTransitioned, CredentialStoreSubstituteSubjectFactory,
    CredentialStoreSubstituteSubjectFactoryConstructorParams,
    InspectCredentialStoreSubstituteSnapshotParams,
    InspectCredentialStoreSubstituteSnapshotPayload, SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
    ScopeCredentialStoreSubstituteParams, ScopeCredentialStoreSubstitutePayload,
    TransitionCredentialStoreSubstituteStateParams,
    TransitionCredentialStoreSubstituteStatePayload,
};

pub use super::mock_contract::{
    AdvanceCredentialStoreContractClockParamsOverrides,
    AdvanceCredentialStoreContractClockPayloadOverrides,
    CredentialStorePortContractReportOverrides, CredentialStorePortContractRunnerDepsOverrides,
    CredentialStorePortContractRunnerParamsOverrides,
    CredentialStorePortContractRunnerPayloadOverrides,
    PrepareCredentialStoreContractSubjectParamsOverrides,
    PrepareCredentialStoreContractSubjectPayloadOverrides,
    PreparedCredentialStoreContractSubjectOverrides,
    build_advance_credential_store_contract_clock_params,
    build_advance_credential_store_contract_clock_payload,
    build_credential_store_port_contract_report, build_credential_store_port_contract_runner_deps,
    build_credential_store_port_contract_runner_params,
    build_credential_store_port_contract_runner_payload,
    build_prepare_credential_store_contract_subject_params,
    build_prepare_credential_store_contract_subject_payload,
    build_prepared_credential_store_contract_subject, mock_run_credential_store_port_contract,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000_u64;
const DEFAULT_MASTER_SEAL_KEY_FILL_BYTE: u8 = 0x5C_u8;
const DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.credential-store.default";

pub(super) fn build_default_master_seal_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_MASTER_SEAL_KEY_FILL_BYTE;
            SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES
        ]),
    })
}

pub(super) fn build_default_backing_idempotency_store_params() -> IdempotencyStoreCallParams {
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    });
    build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: None,
        plan_params: Some(plan_params),
    })
}

/// Optional field overrides for [`build_credential_store_port_substitute_constructor_params`] and [`build_credential_store_port_substitute`].
#[derive(Clone, Default)]
pub struct CredentialStorePortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement initial [`CredentialStoreSubstituteState`].
    pub initial_state: Option<CredentialStoreSubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` master seal key.
    pub keystore_master_seal_key: Option<SecretWrapper>,
    /// Optional replacement backing [`IdempotencyStorePortSubstitute`].
    pub idempotency_store_substitute: Option<IdempotencyStorePortSubstitute>,
    /// Optional replacement backing [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional explicit `Option<CredentialStoreHolderScope>` confining the handle.
    pub confined_holder_scope: Option<Option<CredentialStoreHolderScope>>,
}

/// Builds valid [`CredentialStorePortSubstituteConstructorParams`].
#[must_use]
pub fn build_credential_store_port_substitute_constructor_params(
    overrides: CredentialStorePortSubstituteConstructorParamsOverrides,
) -> CredentialStorePortSubstituteConstructorParams {
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS);
    let idempotency_store_substitute =
        overrides.idempotency_store_substitute.unwrap_or_else(|| {
            build_idempotency_store_port_substitute(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    initial_unix_millis: Some(initial_unix_millis.max(1_u64)),
                    ..Default::default()
                },
            )
        });
    CredentialStorePortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_credential_store_declaration(Default::default())),
        initial_state: overrides
            .initial_state
            .unwrap_or(CredentialStoreSubstituteState::Healthy),
        initial_unix_millis,
        keystore_master_seal_key: overrides
            .keystore_master_seal_key
            .unwrap_or_else(build_default_master_seal_key),
        idempotency_store_substitute,
        idempotency_store_params: overrides
            .idempotency_store_params
            .unwrap_or_else(build_default_backing_idempotency_store_params),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        confined_holder_scope: overrides.confined_holder_scope.unwrap_or(None),
    }
}

/// Builds a real stateful [`CredentialStorePortSubstitute`] from valid overrides.
#[must_use]
pub fn build_credential_store_port_substitute(
    overrides: CredentialStorePortSubstituteConstructorParamsOverrides,
) -> CredentialStorePortSubstitute {
    let params = build_credential_store_port_substitute_constructor_params(overrides);
    match CredentialStorePortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let factory = build_credential_store_substitute_subject_factory(Default::default());
            CredentialStorePortSubstitute::from_subject_factory(
                CredentialStoreSubstituteFromFactoryParams {
                    initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
                    factory,
                    initial_state: CredentialStoreSubstituteState::Healthy,
                },
            )
        }
    }
}

/// Optional field overrides for [`build_credential_store_substitute_subject_factory_constructor_params`] and [`build_credential_store_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` master seal key.
    pub keystore_master_seal_key: Option<SecretWrapper>,
    /// Optional replacement backing [`IdempotencyStoreSubstituteSubjectFactory`].
    pub idempotency_store_factory: Option<IdempotencyStoreSubstituteSubjectFactory>,
    /// Optional replacement backing [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds valid [`CredentialStoreSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_credential_store_substitute_subject_factory_constructor_params(
    overrides: CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides,
) -> CredentialStoreSubstituteSubjectFactoryConstructorParams {
    let default_initial_unix_millis = overrides
        .default_initial_unix_millis
        .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS);
    let idempotency_store_factory = overrides.idempotency_store_factory.unwrap_or_else(|| {
        build_idempotency_store_substitute_subject_factory(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                default_initial_unix_millis: Some(default_initial_unix_millis.max(1_u64)),
                ..Default::default()
            },
        )
    });
    CredentialStoreSubstituteSubjectFactoryConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_credential_store_declaration(Default::default())),
        default_initial_unix_millis,
        keystore_master_seal_key: overrides
            .keystore_master_seal_key
            .unwrap_or_else(build_default_master_seal_key),
        idempotency_store_factory,
        idempotency_store_params: overrides
            .idempotency_store_params
            .unwrap_or_else(build_default_backing_idempotency_store_params),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Builds a real validated [`CredentialStoreSubstituteSubjectFactory`] from valid overrides.
#[must_use]
pub fn build_credential_store_substitute_subject_factory(
    overrides: CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides,
) -> CredentialStoreSubstituteSubjectFactory {
    let params = build_credential_store_substitute_subject_factory_constructor_params(overrides);
    match CredentialStoreSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => CredentialStoreSubstituteSubjectFactory {
            declaration: build_credential_store_declaration(Default::default()),
            default_initial_unix_millis: NonZeroU64::MIN,
            keystore_master_seal_key: build_default_master_seal_key(),
            idempotency_store_factory: build_idempotency_store_substitute_subject_factory(
                Default::default(),
            ),
            idempotency_store_params: build_default_backing_idempotency_store_params(),
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
        },
    }
}

/// Optional field overrides for [`build_credential_store_substitute_from_factory_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CredentialStoreSubstituteFromFactoryParamsOverrides {
    /// Optional replacement validated [`CredentialStoreSubstituteSubjectFactory`].
    pub factory: Option<CredentialStoreSubstituteSubjectFactory>,
    /// Optional replacement initial [`CredentialStoreSubstituteState`].
    pub initial_state: Option<CredentialStoreSubstituteState>,
    /// Optional replacement `NonZeroU64` `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
}

/// Builds valid [`CredentialStoreSubstituteFromFactoryParams`].
#[must_use]
pub fn build_credential_store_substitute_from_factory_params(
    overrides: CredentialStoreSubstituteFromFactoryParamsOverrides,
) -> CredentialStoreSubstituteFromFactoryParams {
    let factory = overrides
        .factory
        .unwrap_or_else(|| build_credential_store_substitute_subject_factory(Default::default()));
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    CredentialStoreSubstituteFromFactoryParams {
        factory,
        initial_state: overrides
            .initial_state
            .unwrap_or(CredentialStoreSubstituteState::Healthy),
        initial_unix_millis,
    }
}

/// Optional field overrides for [`build_scope_credential_store_substitute_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeCredentialStoreSubstituteParamsOverrides {
    /// Optional replacement confining [`CredentialStoreHolderScope`].
    pub confined_holder_scope: Option<CredentialStoreHolderScope>,
}

/// Builds valid [`ScopeCredentialStoreSubstituteParams`].
#[must_use]
pub fn build_scope_credential_store_substitute_params(
    overrides: ScopeCredentialStoreSubstituteParamsOverrides,
) -> ScopeCredentialStoreSubstituteParams {
    ScopeCredentialStoreSubstituteParams {
        confined_holder_scope: overrides
            .confined_holder_scope
            .unwrap_or_else(|| build_credential_store_holder_scope(Default::default())),
    }
}

/// Optional field overrides for [`build_scope_credential_store_substitute_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeCredentialStoreSubstitutePayloadOverrides {}

/// Builds valid [`ScopeCredentialStoreSubstitutePayload`].
#[must_use]
pub const fn build_scope_credential_store_substitute_payload(
    overrides: ScopeCredentialStoreSubstitutePayloadOverrides,
) -> ScopeCredentialStoreSubstitutePayload {
    let ScopeCredentialStoreSubstitutePayloadOverrides {} = overrides;
    ScopeCredentialStoreSubstitutePayload {}
}

/// Optional field overrides for [`build_transition_credential_store_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionCredentialStoreSubstituteStateParamsOverrides {
    /// Optional replacement target [`CredentialStoreSubstituteState`].
    pub target_state: Option<CredentialStoreSubstituteState>,
}

/// Builds valid [`TransitionCredentialStoreSubstituteStateParams`].
#[must_use]
pub const fn build_transition_credential_store_substitute_state_params(
    overrides: TransitionCredentialStoreSubstituteStateParamsOverrides,
) -> TransitionCredentialStoreSubstituteStateParams {
    TransitionCredentialStoreSubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => CredentialStoreSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_credential_store_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionCredentialStoreSubstituteStatePayloadOverrides {}

/// Builds valid [`TransitionCredentialStoreSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_credential_store_substitute_state_payload(
    overrides: TransitionCredentialStoreSubstituteStatePayloadOverrides,
) -> TransitionCredentialStoreSubstituteStatePayload {
    let TransitionCredentialStoreSubstituteStatePayloadOverrides {} = overrides;
    TransitionCredentialStoreSubstituteStatePayload {}
}

/// Optional field overrides for [`build_credential_store_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredentialStoreSubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<CredentialStoreSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<CredentialStoreSubstituteState>,
}

/// Builds valid [`CredentialStoreSubstituteStateTransitioned`].
#[must_use]
pub const fn build_credential_store_substitute_state_transitioned(
    overrides: CredentialStoreSubstituteStateTransitionedOverrides,
) -> CredentialStoreSubstituteStateTransitioned {
    CredentialStoreSubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => CredentialStoreSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => CredentialStoreSubstituteState::KeychainLocked,
        },
    }
}

/// Optional field overrides for [`build_advance_credential_store_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCredentialStoreSubstituteClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceCredentialStoreSubstituteClockParams`].
#[must_use]
pub const fn build_advance_credential_store_substitute_clock_params(
    overrides: AdvanceCredentialStoreSubstituteClockParamsOverrides,
) -> AdvanceCredentialStoreSubstituteClockParams {
    AdvanceCredentialStoreSubstituteClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_credential_store_substitute_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCredentialStoreSubstituteClockPayloadOverrides {}

/// Builds valid [`AdvanceCredentialStoreSubstituteClockPayload`].
#[must_use]
pub const fn build_advance_credential_store_substitute_clock_payload(
    overrides: AdvanceCredentialStoreSubstituteClockPayloadOverrides,
) -> AdvanceCredentialStoreSubstituteClockPayload {
    let AdvanceCredentialStoreSubstituteClockPayloadOverrides {} = overrides;
    AdvanceCredentialStoreSubstituteClockPayload {}
}

/// Optional field overrides for [`build_credential_store_substitute_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredentialStoreSubstituteClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`CredentialStoreSubstituteClockAdvanced`].
#[must_use]
pub const fn build_credential_store_substitute_clock_advanced(
    overrides: CredentialStoreSubstituteClockAdvancedOverrides,
) -> CredentialStoreSubstituteClockAdvanced {
    let previous_unix_millis = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_INITIAL_UNIX_MILLIS,
    };
    let current_unix_millis = match overrides.current_unix_millis {
        Some(ts) => ts,
        None => previous_unix_millis.saturating_add(DEFAULT_CLOCK_DELTA_MILLIS),
    };
    CredentialStoreSubstituteClockAdvanced {
        previous_unix_millis,
        current_unix_millis,
    }
}

/// Optional field overrides for [`build_inspect_credential_store_substitute_snapshot_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectCredentialStoreSubstituteSnapshotParamsOverrides {
    /// Optional explicit `Option<PrincipalId>` principal filter.
    pub principal_filter: Option<Option<PrincipalId>>,
}

/// Builds valid [`InspectCredentialStoreSubstituteSnapshotParams`].
#[must_use]
pub fn build_inspect_credential_store_substitute_snapshot_params(
    overrides: InspectCredentialStoreSubstituteSnapshotParamsOverrides,
) -> InspectCredentialStoreSubstituteSnapshotParams {
    InspectCredentialStoreSubstituteSnapshotParams {
        principal_filter: overrides.principal_filter.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_inspect_credential_store_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectCredentialStoreSubstituteSnapshotPayloadOverrides {}

/// Builds valid [`InspectCredentialStoreSubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_credential_store_substitute_snapshot_payload(
    overrides: InspectCredentialStoreSubstituteSnapshotPayloadOverrides,
) -> InspectCredentialStoreSubstituteSnapshotPayload {
    let InspectCredentialStoreSubstituteSnapshotPayloadOverrides {} = overrides;
    InspectCredentialStoreSubstituteSnapshotPayload {}
}

/// Optional field overrides for [`build_credential_store_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialStoreSubstituteSnapshotOverrides {
    /// Optional replacement [`CredentialStoreIdentifier`].
    pub identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement `keystore_namespace`.
    pub keystore_namespace: Option<String>,
    /// Optional replacement `active_state`.
    pub active_state: Option<CredentialStoreSubstituteState>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `provisional_slot_count`.
    pub provisional_slot_count: Option<u32>,
    /// Optional replacement `active_slot_count`.
    pub active_slot_count: Option<u32>,
    /// Optional replacement `compensated_removed_slot_count`.
    pub compensated_removed_slot_count: Option<u32>,
    /// Optional replacement `retired_slot_count`.
    pub retired_slot_count: Option<u32>,
    /// Optional replacement `active_sealed_key_count`.
    pub active_sealed_key_count: Option<u32>,
    /// Optional replacement `erased_sealed_key_count`.
    pub erased_sealed_key_count: Option<u32>,
}

/// Builds valid [`CredentialStoreSubstituteSnapshot`].
#[must_use]
pub fn build_credential_store_substitute_snapshot(
    overrides: CredentialStoreSubstituteSnapshotOverrides,
) -> CredentialStoreSubstituteSnapshot {
    CredentialStoreSubstituteSnapshot {
        identifier: overrides
            .identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        keystore_namespace: overrides
            .keystore_namespace
            .unwrap_or_else(|| DEFAULT_KEYSTORE_NAMESPACE.to_owned()),
        active_state: overrides
            .active_state
            .unwrap_or(CredentialStoreSubstituteState::Healthy),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        provisional_slot_count: overrides.provisional_slot_count.unwrap_or(0_u32),
        active_slot_count: overrides.active_slot_count.unwrap_or(0_u32),
        compensated_removed_slot_count: overrides.compensated_removed_slot_count.unwrap_or(0_u32),
        retired_slot_count: overrides.retired_slot_count.unwrap_or(0_u32),
        active_sealed_key_count: overrides.active_sealed_key_count.unwrap_or(0_u32),
        erased_sealed_key_count: overrides.erased_sealed_key_count.unwrap_or(0_u32),
    }
}
