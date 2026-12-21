//! Reusable `test-support` `Overrides` structs, `build_*` builders, and re-exports of port-contract builders and [`mock_run_cas_port_contract`] for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{CasMemberDeclaration, CasProjectPinId, build_cas_member_declaration};
use crate::port::CasCommitVisibility;

use super::interface::{
    AdvanceCasSubstituteClockParams, AdvanceCasSubstituteClockPayload,
    CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS, CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
    CasPortSubstitute, CasPortSubstituteConstructorParams, CasPortSubstituteSnapshot,
    CasSubstituteClockAdvanced, CasSubstituteFromFactoryParams, CasSubstituteLeaseConfigured,
    CasSubstituteState, CasSubstituteStateTransitioned, CasSubstituteSubjectFactory,
    CasSubstituteSubjectFactoryConstructorParams, ConfigureCasSubstituteLeaseParams,
    ConfigureCasSubstituteLeasePayload, InspectCasSubstituteSnapshotParams,
    InspectCasSubstituteSnapshotPayload, TransitionCasSubstituteStateParams,
    TransitionCasSubstituteStatePayload,
};

pub use super::mock_contract::{
    AdvanceCasContractClockParamsOverrides, AdvanceCasContractClockPayloadOverrides,
    CasPortContractReportOverrides, CasPortContractRunnerDepsOverrides,
    CasPortContractRunnerParamsOverrides, CasPortContractRunnerPayloadOverrides,
    PrepareCasPortContractSubjectParamsOverrides, PrepareCasPortContractSubjectPayloadOverrides,
    PreparedCasPortContractSubjectOverrides, build_advance_cas_contract_clock_params,
    build_advance_cas_contract_clock_payload, build_cas_port_contract_report,
    build_cas_port_contract_runner_deps, build_cas_port_contract_runner_params,
    build_cas_port_contract_runner_payload, build_prepare_cas_port_contract_subject_params,
    build_prepare_cas_port_contract_subject_payload, build_prepared_cas_port_contract_subject,
    mock_run_cas_port_contract,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000_u64;
const DEFAULT_FINGERPRINT_KEY_FILL_BYTE: u8 = 0x5A_u8;

pub(super) fn build_default_fingerprint_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_FINGERPRINT_KEY_FILL_BYTE;
            CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES
        ]),
    })
}

/// Optional field overrides for [`build_cas_port_substitute_constructor_params`] and [`build_cas_port_substitute`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CasPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`CasMemberDeclaration`].
    pub declaration: Option<CasMemberDeclaration>,
    /// Optional replacement initial [`CasSubstituteState`].
    pub initial_state: Option<CasSubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
    /// Optional replacement `32`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    pub fingerprint_key: Option<SecretWrapper>,
}

/// Builds valid [`CasPortSubstituteConstructorParams`].
#[must_use]
pub fn build_cas_port_substitute_constructor_params(
    overrides: CasPortSubstituteConstructorParamsOverrides,
) -> CasPortSubstituteConstructorParams {
    CasPortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_cas_member_declaration(Default::default())),
        initial_state: overrides
            .initial_state
            .unwrap_or(CasSubstituteState::Healthy),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        lease_duration_millis: overrides
            .lease_duration_millis
            .unwrap_or(CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS),
        fingerprint_key: overrides
            .fingerprint_key
            .unwrap_or_else(build_default_fingerprint_key),
    }
}

/// Builds a real stateful [`CasPortSubstitute`] from valid overrides.
#[must_use]
pub fn build_cas_port_substitute(
    overrides: CasPortSubstituteConstructorParamsOverrides,
) -> CasPortSubstitute {
    let params = build_cas_port_substitute_constructor_params(overrides);
    match CasPortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let factory = build_cas_substitute_subject_factory(Default::default());
            CasPortSubstitute::from_subject_factory(CasSubstituteFromFactoryParams {
                initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
                factory,
                initial_state: CasSubstituteState::Healthy,
            })
        }
    }
}

/// Optional field overrides for [`build_cas_substitute_subject_factory_constructor_params`] and [`build_cas_substitute_subject_factory`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CasSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`CasMemberDeclaration`].
    pub declaration: Option<CasMemberDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement `default_lease_duration_millis`.
    pub default_lease_duration_millis: Option<u64>,
    /// Optional replacement `32`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    pub fingerprint_key: Option<SecretWrapper>,
}

/// Builds valid [`CasSubstituteSubjectFactoryConstructorParams`].
#[must_use]
pub fn build_cas_substitute_subject_factory_constructor_params(
    overrides: CasSubstituteSubjectFactoryConstructorParamsOverrides,
) -> CasSubstituteSubjectFactoryConstructorParams {
    CasSubstituteSubjectFactoryConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_cas_member_declaration(Default::default())),
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        default_lease_duration_millis: overrides
            .default_lease_duration_millis
            .unwrap_or(CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS),
        fingerprint_key: overrides
            .fingerprint_key
            .unwrap_or_else(build_default_fingerprint_key),
    }
}

/// Builds a real validated [`CasSubstituteSubjectFactory`] from valid overrides.
#[must_use]
pub fn build_cas_substitute_subject_factory(
    overrides: CasSubstituteSubjectFactoryConstructorParamsOverrides,
) -> CasSubstituteSubjectFactory {
    let params = build_cas_substitute_subject_factory_constructor_params(overrides);
    match CasSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => CasSubstituteSubjectFactory {
            declaration: build_cas_member_declaration(Default::default()),
            default_initial_unix_millis: NonZeroU64::MIN,
            default_lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
            fingerprint_key: build_default_fingerprint_key(),
        },
    }
}

/// Optional field overrides for [`build_cas_substitute_from_factory_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CasSubstituteFromFactoryParamsOverrides {
    /// Optional replacement validated [`CasSubstituteSubjectFactory`].
    pub factory: Option<CasSubstituteSubjectFactory>,
    /// Optional replacement initial [`CasSubstituteState`].
    pub initial_state: Option<CasSubstituteState>,
    /// Optional replacement `NonZeroU64` `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
}

/// Builds valid [`CasSubstituteFromFactoryParams`].
#[must_use]
pub fn build_cas_substitute_from_factory_params(
    overrides: CasSubstituteFromFactoryParamsOverrides,
) -> CasSubstituteFromFactoryParams {
    let factory = overrides
        .factory
        .unwrap_or_else(|| build_cas_substitute_subject_factory(Default::default()));
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| factory.default_initial_nonzero_unix_millis());
    CasSubstituteFromFactoryParams {
        factory,
        initial_state: overrides
            .initial_state
            .unwrap_or(CasSubstituteState::Healthy),
        initial_unix_millis,
    }
}

/// Optional field overrides for [`build_transition_cas_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionCasSubstituteStateParamsOverrides {
    /// Optional replacement target [`CasSubstituteState`].
    pub target_state: Option<CasSubstituteState>,
}

/// Builds valid [`TransitionCasSubstituteStateParams`].
#[must_use]
pub const fn build_transition_cas_substitute_state_params(
    overrides: TransitionCasSubstituteStateParamsOverrides,
) -> TransitionCasSubstituteStateParams {
    TransitionCasSubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => CasSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_cas_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionCasSubstituteStatePayloadOverrides;

/// Builds valid [`TransitionCasSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_cas_substitute_state_payload(
    _overrides: TransitionCasSubstituteStatePayloadOverrides,
) -> TransitionCasSubstituteStatePayload {
    TransitionCasSubstituteStatePayload
}

/// Optional field overrides for [`build_cas_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasSubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<CasSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<CasSubstituteState>,
}

/// Builds valid [`CasSubstituteStateTransitioned`].
#[must_use]
pub const fn build_cas_substitute_state_transitioned(
    overrides: CasSubstituteStateTransitionedOverrides,
) -> CasSubstituteStateTransitioned {
    CasSubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => CasSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => CasSubstituteState::PreCustodyBackendOffline,
        },
    }
}

/// Optional field overrides for [`build_advance_cas_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCasSubstituteClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceCasSubstituteClockParams`].
#[must_use]
pub const fn build_advance_cas_substitute_clock_params(
    overrides: AdvanceCasSubstituteClockParamsOverrides,
) -> AdvanceCasSubstituteClockParams {
    AdvanceCasSubstituteClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_cas_substitute_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCasSubstituteClockPayloadOverrides;

/// Builds valid [`AdvanceCasSubstituteClockPayload`].
#[must_use]
pub const fn build_advance_cas_substitute_clock_payload(
    _overrides: AdvanceCasSubstituteClockPayloadOverrides,
) -> AdvanceCasSubstituteClockPayload {
    AdvanceCasSubstituteClockPayload
}

/// Optional field overrides for [`build_cas_substitute_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasSubstituteClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`CasSubstituteClockAdvanced`].
#[must_use]
pub const fn build_cas_substitute_clock_advanced(
    overrides: CasSubstituteClockAdvancedOverrides,
) -> CasSubstituteClockAdvanced {
    let previous_unix_millis = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_INITIAL_UNIX_MILLIS,
    };
    let current_unix_millis = match overrides.current_unix_millis {
        Some(ts) => ts,
        None => previous_unix_millis.saturating_add(DEFAULT_CLOCK_DELTA_MILLIS),
    };
    CasSubstituteClockAdvanced {
        previous_unix_millis,
        current_unix_millis,
    }
}

/// Optional field overrides for [`build_configure_cas_substitute_lease_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigureCasSubstituteLeaseParamsOverrides {
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
}

/// Builds valid [`ConfigureCasSubstituteLeaseParams`].
#[must_use]
pub const fn build_configure_cas_substitute_lease_params(
    overrides: ConfigureCasSubstituteLeaseParamsOverrides,
) -> ConfigureCasSubstituteLeaseParams {
    ConfigureCasSubstituteLeaseParams {
        lease_duration_millis: match overrides.lease_duration_millis {
            Some(duration) => duration,
            None => CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_configure_cas_substitute_lease_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigureCasSubstituteLeasePayloadOverrides;

/// Builds valid [`ConfigureCasSubstituteLeasePayload`].
#[must_use]
pub const fn build_configure_cas_substitute_lease_payload(
    _overrides: ConfigureCasSubstituteLeasePayloadOverrides,
) -> ConfigureCasSubstituteLeasePayload {
    ConfigureCasSubstituteLeasePayload
}

/// Optional field overrides for [`build_cas_substitute_lease_configured`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasSubstituteLeaseConfiguredOverrides {
    /// Optional replacement `previous_lease_duration_millis`.
    pub previous_lease_duration_millis: Option<u64>,
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
}

/// Builds valid [`CasSubstituteLeaseConfigured`].
#[must_use]
pub const fn build_cas_substitute_lease_configured(
    overrides: CasSubstituteLeaseConfiguredOverrides,
) -> CasSubstituteLeaseConfigured {
    CasSubstituteLeaseConfigured {
        previous_lease_duration_millis: match overrides.previous_lease_duration_millis {
            Some(duration) => duration,
            None => CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        },
        lease_duration_millis: match overrides.lease_duration_millis {
            Some(duration) => duration,
            None => CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_inspect_cas_substitute_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectCasSubstituteSnapshotParamsOverrides {
    /// Optional explicit `Option<CtMerkle512Root>` root filter.
    pub target_root_filter: Option<Option<CtMerkle512Root>>,
}

/// Builds valid [`InspectCasSubstituteSnapshotParams`].
#[must_use]
pub const fn build_inspect_cas_substitute_snapshot_params(
    overrides: InspectCasSubstituteSnapshotParamsOverrides,
) -> InspectCasSubstituteSnapshotParams {
    InspectCasSubstituteSnapshotParams {
        target_root_filter: match overrides.target_root_filter {
            Some(filter) => filter,
            None => None,
        },
    }
}

/// Optional field overrides for [`build_inspect_cas_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectCasSubstituteSnapshotPayloadOverrides;

/// Builds valid [`InspectCasSubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_cas_substitute_snapshot_payload(
    _overrides: InspectCasSubstituteSnapshotPayloadOverrides,
) -> InspectCasSubstituteSnapshotPayload {
    InspectCasSubstituteSnapshotPayload
}

/// Optional field overrides for [`build_cas_port_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasPortSubstituteSnapshotOverrides {
    /// Optional replacement [`CasMemberDeclaration`].
    pub declaration: Option<CasMemberDeclaration>,
    /// Optional replacement `active_state`.
    pub active_state: Option<CasSubstituteState>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
    /// Optional explicit `Option<FencingToken>`.
    pub last_issued_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `finalized_artifact_count`.
    pub finalized_artifact_count: Option<u64>,
    /// Optional replacement `provisional_artifact_count`.
    pub provisional_artifact_count: Option<u64>,
    /// Optional replacement `retained_plaintext_bytes`.
    pub retained_plaintext_bytes: Option<u64>,
    /// Optional replacement `pinned_artifact_count`.
    pub pinned_artifact_count: Option<u64>,
    /// Optional replacement `pinned_plaintext_bytes`.
    pub pinned_plaintext_bytes: Option<u64>,
    /// Optional replacement `unpinned_evictable_bytes`.
    pub unpinned_evictable_bytes: Option<u64>,
    /// Optional replacement `active_project_pin_count`.
    pub active_project_pin_count: Option<u64>,
    /// Optional replacement `evicted_artifact_count`.
    pub evicted_artifact_count: Option<u64>,
    /// Optional replacement `evicted_plaintext_bytes`.
    pub evicted_plaintext_bytes: Option<u64>,
    /// Optional replacement `hit_count`.
    pub hit_count: Option<u64>,
    /// Optional replacement `miss_count`.
    pub miss_count: Option<u64>,
    /// Optional replacement `cross_project_shared_artifact_count`.
    pub cross_project_shared_artifact_count: Option<u64>,
    /// Optional replacement `cross_project_reuse_count`.
    pub cross_project_reuse_count: Option<u64>,
    /// Optional replacement `in_flight_stage_key_count`.
    pub in_flight_stage_key_count: Option<usize>,
    /// Optional replacement `settled_stage_key_count`.
    pub settled_stage_key_count: Option<usize>,
    /// Optional explicit `Option<CasCommitVisibility>`.
    pub filtered_root_visibility: Option<Option<CasCommitVisibility>>,
    /// Optional replacement `filtered_root_resolving_projects`.
    pub filtered_root_resolving_projects: Option<BTreeSet<CasProjectPinId>>,
}

/// Builds valid [`CasPortSubstituteSnapshot`].
#[must_use]
pub fn build_cas_port_substitute_snapshot(
    overrides: CasPortSubstituteSnapshotOverrides,
) -> CasPortSubstituteSnapshot {
    CasPortSubstituteSnapshot {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_cas_member_declaration(Default::default())),
        active_state: overrides
            .active_state
            .unwrap_or(CasSubstituteState::Healthy),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        lease_duration_millis: overrides
            .lease_duration_millis
            .unwrap_or(CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS),
        last_issued_fencing_token: overrides.last_issued_fencing_token.unwrap_or(None),
        finalized_artifact_count: overrides.finalized_artifact_count.unwrap_or(0_u64),
        provisional_artifact_count: overrides.provisional_artifact_count.unwrap_or(0_u64),
        retained_plaintext_bytes: overrides.retained_plaintext_bytes.unwrap_or(0_u64),
        pinned_artifact_count: overrides.pinned_artifact_count.unwrap_or(0_u64),
        pinned_plaintext_bytes: overrides.pinned_plaintext_bytes.unwrap_or(0_u64),
        unpinned_evictable_bytes: overrides.unpinned_evictable_bytes.unwrap_or(0_u64),
        active_project_pin_count: overrides.active_project_pin_count.unwrap_or(0_u64),
        evicted_artifact_count: overrides.evicted_artifact_count.unwrap_or(0_u64),
        evicted_plaintext_bytes: overrides.evicted_plaintext_bytes.unwrap_or(0_u64),
        hit_count: overrides.hit_count.unwrap_or(0_u64),
        miss_count: overrides.miss_count.unwrap_or(0_u64),
        cross_project_shared_artifact_count: overrides
            .cross_project_shared_artifact_count
            .unwrap_or(0_u64),
        cross_project_reuse_count: overrides.cross_project_reuse_count.unwrap_or(0_u64),
        in_flight_stage_key_count: overrides.in_flight_stage_key_count.unwrap_or(0_usize),
        settled_stage_key_count: overrides.settled_stage_key_count.unwrap_or(0_usize),
        filtered_root_visibility: overrides.filtered_root_visibility.unwrap_or(None),
        filtered_root_resolving_projects: overrides
            .filtered_root_resolving_projects
            .unwrap_or_default(),
    }
}
