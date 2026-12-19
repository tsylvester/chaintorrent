//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for substitute, endpoint-batch, object-entry, snapshot, and mutation types in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, SwarmCodecKind,
    SwarmLocatorKind, SwarmLocatorProduct, build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
};

use crate::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, DiscoveryStagePlanParams, DiscoveryStagePlanParamsOverrides,
    build_discovery_declaration, build_discovery_stage_plan_params,
};

use super::interface::{
    DiscoveryBoundedEndpointBatch, DiscoveryBoundedEndpointBatchConstructorParams,
    DiscoveryPortSubstitute, DiscoveryPortSubstituteConstructorParams,
    DiscoveryPortSubstituteSnapshot, DiscoveryPortSubstituteStateParams,
    DiscoverySubstituteInvocationRecord, DiscoverySubstituteObjectEntry,
    DiscoverySubstituteObjectEntryConstructorParams, DiscoverySubstituteScriptedStep,
    DiscoverySubstituteServiceMode, DiscoverySubstituteServiceState,
    DiscoverySubstituteStateSummary, EmptyDiscoverySubstituteObjectEntryParams,
    EnqueueDiscoverySubstituteStepsParams, PairEndpointBatchParams,
    SetDiscoverySubstituteStateParams, SingleEndpointBatchParams,
    SinglePeerDiscoverySubstituteObjectEntryParams, UpsertDiscoverySubstituteObjectParams,
};

pub use super::mock_harness::{
    ApplyDiscoveryPortContractScenarioParamsOverrides,
    ApplyDiscoveryPortContractScenarioPayloadOverrides,
    ApplyDiscoveryPortContractScenarioSuccessReturnOverrides, DiscoveryPortContractDepsOverrides,
    DiscoveryPortContractErrorOverrides, DiscoveryPortContractParamsOverrides,
    DiscoveryPortContractPayloadOverrides, DiscoveryPortContractSuccessReturnOverrides,
    build_apply_discovery_port_contract_scenario_params,
    build_apply_discovery_port_contract_scenario_payload,
    build_apply_discovery_port_contract_scenario_success_return,
    build_discovery_port_contract_deps, build_discovery_port_contract_error,
    build_discovery_port_contract_params, build_discovery_port_contract_payload,
    build_discovery_port_contract_success_return, mock_run_discovery_port_contract,
};

fn default_primary_endpoint() -> CandidatePeerEndpoint {
    CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ))
}

fn default_secondary_endpoint() -> CandidatePeerEndpoint {
    CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(
        Ipv6PeerEndpointOverrides::default(),
    ))
}

/// Optional field overrides for [`build_single_endpoint_batch_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleEndpointBatchParamsOverrides {
    /// Optional replacement single [`CandidatePeerEndpoint`].
    pub endpoint: Option<CandidatePeerEndpoint>,
}

/// Builds valid [`SingleEndpointBatchParams`] defaulting to global unicast IPv4 `1.1.1.1:6881`.
#[must_use]
pub fn build_single_endpoint_batch_params(
    overrides: SingleEndpointBatchParamsOverrides,
) -> SingleEndpointBatchParams {
    SingleEndpointBatchParams {
        endpoint: overrides.endpoint.unwrap_or_else(default_primary_endpoint),
    }
}

/// Optional field overrides for [`build_pair_endpoint_batch_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairEndpointBatchParamsOverrides {
    /// Optional replacement primary [`CandidatePeerEndpoint`].
    pub primary: Option<CandidatePeerEndpoint>,
    /// Optional replacement secondary [`CandidatePeerEndpoint`].
    pub secondary: Option<CandidatePeerEndpoint>,
}

/// Builds valid [`PairEndpointBatchParams`] defaulting to global unicast IPv4 and IPv6 peers.
#[must_use]
pub fn build_pair_endpoint_batch_params(
    overrides: PairEndpointBatchParamsOverrides,
) -> PairEndpointBatchParams {
    PairEndpointBatchParams {
        primary: overrides.primary.unwrap_or_else(default_primary_endpoint),
        secondary: overrides
            .secondary
            .unwrap_or_else(default_secondary_endpoint),
    }
}

/// Optional field overrides for [`build_discovery_bounded_endpoint_batch_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryBoundedEndpointBatchConstructorParamsOverrides {
    /// Optional replacement endpoint vector.
    pub endpoints: Option<Vec<CandidatePeerEndpoint>>,
}

/// Builds valid [`DiscoveryBoundedEndpointBatchConstructorParams`] defaulting to one global unicast IPv4 endpoint.
#[must_use]
pub fn build_discovery_bounded_endpoint_batch_constructor_params(
    overrides: DiscoveryBoundedEndpointBatchConstructorParamsOverrides,
) -> DiscoveryBoundedEndpointBatchConstructorParams {
    DiscoveryBoundedEndpointBatchConstructorParams {
        endpoints: overrides
            .endpoints
            .unwrap_or_else(|| vec![default_primary_endpoint()]),
    }
}

/// Optional field overrides for [`build_discovery_bounded_endpoint_batch`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryBoundedEndpointBatchOverrides {
    /// Optional replacement endpoint vector (`1..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`).
    pub endpoints: Option<Vec<CandidatePeerEndpoint>>,
}

/// Builds a valid [`DiscoveryBoundedEndpointBatch`] via [`DiscoveryBoundedEndpointBatch::try_new`].
#[must_use]
pub fn build_discovery_bounded_endpoint_batch(
    overrides: DiscoveryBoundedEndpointBatchOverrides,
) -> DiscoveryBoundedEndpointBatch {
    DiscoveryBoundedEndpointBatch::try_new(
        build_discovery_bounded_endpoint_batch_constructor_params(
            DiscoveryBoundedEndpointBatchConstructorParamsOverrides {
                endpoints: overrides.endpoints,
            },
        ),
    )
    .expect("built DiscoveryBoundedEndpointBatchConstructorParams satisfy batch invariants")
}

/// Optional overrides for [`build_empty_discovery_substitute_object_entry_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDiscoverySubstituteObjectEntryParamsOverrides;

/// Builds fieldless [`EmptyDiscoverySubstituteObjectEntryParams`].
#[must_use]
pub const fn build_empty_discovery_substitute_object_entry_params(
    _overrides: EmptyDiscoverySubstituteObjectEntryParamsOverrides,
) -> EmptyDiscoverySubstituteObjectEntryParams {
    EmptyDiscoverySubstituteObjectEntryParams
}

/// Optional field overrides for [`build_single_peer_discovery_substitute_object_entry_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SinglePeerDiscoverySubstituteObjectEntryParamsOverrides {
    /// Optional replacement single [`CandidatePeerEndpoint`].
    pub endpoint: Option<CandidatePeerEndpoint>,
}

/// Builds valid [`SinglePeerDiscoverySubstituteObjectEntryParams`] defaulting to global unicast IPv4 `1.1.1.1:6881`.
#[must_use]
pub fn build_single_peer_discovery_substitute_object_entry_params(
    overrides: SinglePeerDiscoverySubstituteObjectEntryParamsOverrides,
) -> SinglePeerDiscoverySubstituteObjectEntryParams {
    SinglePeerDiscoverySubstituteObjectEntryParams {
        endpoint: overrides.endpoint.unwrap_or_else(default_primary_endpoint),
    }
}

/// Optional field overrides for [`build_discovery_substitute_object_entry_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoverySubstituteObjectEntryConstructorParamsOverrides {
    /// Optional replacement seeded [`CandidatePeerEndpoint`] vector.
    pub endpoints: Option<Vec<CandidatePeerEndpoint>>,
    /// Optional replacement deployment-scoped [`SwarmLocatorProduct`] vector.
    pub chain_deployment_locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds valid [`DiscoverySubstituteObjectEntryConstructorParams`] defaulting to one global unicast IPv4 peer and empty `chain_deployment_locators`.
#[must_use]
pub fn build_discovery_substitute_object_entry_constructor_params(
    overrides: DiscoverySubstituteObjectEntryConstructorParamsOverrides,
) -> DiscoverySubstituteObjectEntryConstructorParams {
    DiscoverySubstituteObjectEntryConstructorParams {
        endpoints: overrides
            .endpoints
            .unwrap_or_else(|| vec![default_primary_endpoint()]),
        chain_deployment_locators: overrides.chain_deployment_locators.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_discovery_substitute_object_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoverySubstituteObjectEntryOverrides {
    /// Optional replacement seeded [`CandidatePeerEndpoint`] vector.
    pub endpoints: Option<Vec<CandidatePeerEndpoint>>,
    /// Optional replacement deployment-scoped [`SwarmLocatorProduct`] vector.
    pub chain_deployment_locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds a valid [`DiscoverySubstituteObjectEntry`] via [`DiscoverySubstituteObjectEntry::try_new`].
#[must_use]
pub fn build_discovery_substitute_object_entry(
    overrides: DiscoverySubstituteObjectEntryOverrides,
) -> DiscoverySubstituteObjectEntry {
    DiscoverySubstituteObjectEntry::try_new(
        build_discovery_substitute_object_entry_constructor_params(
            DiscoverySubstituteObjectEntryConstructorParamsOverrides {
                endpoints: overrides.endpoints,
                chain_deployment_locators: overrides.chain_deployment_locators,
            },
        ),
    )
    .expect("built DiscoverySubstituteObjectEntryConstructorParams satisfy entry invariants")
}

/// Optional field overrides for [`build_discovery_port_substitute_state_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortSubstituteStateParamsOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement initial [`DiscoverySubstituteServiceState`].
    pub initial_state: Option<DiscoverySubstituteServiceState>,
}

/// Builds valid [`DiscoveryPortSubstituteStateParams`] defaulting to `build_discovery_declaration` and `Available`.
#[must_use]
pub fn build_discovery_port_substitute_state_params(
    overrides: DiscoveryPortSubstituteStateParamsOverrides,
) -> DiscoveryPortSubstituteStateParams {
    DiscoveryPortSubstituteStateParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_discovery_declaration(DiscoveryDeclarationOverrides::default())
        }),
        initial_state: overrides
            .initial_state
            .unwrap_or(DiscoverySubstituteServiceState::Available),
    }
}

/// Optional field overrides for [`build_discovery_port_substitute_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement initial [`DiscoverySubstituteServiceState`].
    pub initial_state: Option<DiscoverySubstituteServiceState>,
    /// Optional replacement initial tracked-object map.
    pub initial_objects: Option<BTreeMap<MerkleRoot, DiscoverySubstituteObjectEntry>>,
    /// Optional replacement initial FIFO scripted transition vector.
    pub scripted_steps: Option<Vec<DiscoverySubstituteScriptedStep>>,
}

/// Builds valid [`DiscoveryPortSubstituteConstructorParams`] defaulting to `build_discovery_declaration`, `Available`, empty objects, and empty scripted steps.
#[must_use]
pub fn build_discovery_port_substitute_constructor_params(
    overrides: DiscoveryPortSubstituteConstructorParamsOverrides,
) -> DiscoveryPortSubstituteConstructorParams {
    DiscoveryPortSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_discovery_declaration(DiscoveryDeclarationOverrides::default())
        }),
        initial_state: overrides
            .initial_state
            .unwrap_or(DiscoverySubstituteServiceState::Available),
        initial_objects: overrides.initial_objects.unwrap_or_default(),
        scripted_steps: overrides.scripted_steps.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_discovery_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryPortSubstituteOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement initial [`DiscoverySubstituteServiceState`].
    pub initial_state: Option<DiscoverySubstituteServiceState>,
    /// Optional replacement initial tracked-object map.
    pub initial_objects: Option<BTreeMap<MerkleRoot, DiscoverySubstituteObjectEntry>>,
    /// Optional replacement initial FIFO scripted transition vector.
    pub scripted_steps: Option<Vec<DiscoverySubstituteScriptedStep>>,
}

/// Builds a valid stateful [`DiscoveryPortSubstitute`] via [`DiscoveryPortSubstitute::try_new`].
#[must_use]
pub fn build_discovery_port_substitute(
    overrides: DiscoveryPortSubstituteOverrides,
) -> DiscoveryPortSubstitute {
    DiscoveryPortSubstitute::try_new(build_discovery_port_substitute_constructor_params(
        DiscoveryPortSubstituteConstructorParamsOverrides {
            declaration: overrides.declaration,
            initial_state: overrides.initial_state,
            initial_objects: overrides.initial_objects,
            scripted_steps: overrides.scripted_steps,
        },
    ))
    .expect("built DiscoveryPortSubstituteConstructorParams satisfy substitute invariants")
}

/// Optional field overrides for [`build_discovery_substitute_invocation_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoverySubstituteInvocationRecordOverrides {
    /// Optional replacement `invocation_sequence`.
    pub invocation_sequence: Option<u64>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`DiscoveryStagePlanParams`].
    pub stage_plan_params: Option<DiscoveryStagePlanParams>,
    /// Optional replacement `Option<DiscoveryLocatorQueryForm>`.
    pub received_query_form: Option<Option<DiscoveryLocatorQueryForm>>,
    /// Optional replacement `received_locator_count`.
    pub received_locator_count: Option<usize>,
}

/// Builds a valid [`DiscoverySubstituteInvocationRecord`] representing sequence `1` over a fresh `BitTorrentV1` root-only query.
#[must_use]
pub fn build_discovery_substitute_invocation_record(
    overrides: DiscoverySubstituteInvocationRecordOverrides,
) -> DiscoverySubstituteInvocationRecord {
    DiscoverySubstituteInvocationRecord {
        invocation_sequence: overrides.invocation_sequence.unwrap_or(1_u64),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        stage_plan_params: overrides.stage_plan_params.unwrap_or_else(|| {
            build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default())
        }),
        received_query_form: overrides.received_query_form.unwrap_or(Some(
            DiscoveryLocatorQueryForm::RootOnly {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
        )),
        received_locator_count: overrides.received_locator_count.unwrap_or(1_usize),
    }
}

/// Optional field overrides for [`build_discovery_port_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortSubstituteSnapshotOverrides {
    /// Optional replacement [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional replacement active [`DiscoverySubstituteServiceState`].
    pub active_state: Option<DiscoverySubstituteServiceState>,
    /// Optional replacement `tracked_object_count`.
    pub tracked_object_count: Option<usize>,
    /// Optional replacement `pending_scripted_steps`.
    pub pending_scripted_steps: Option<usize>,
    /// Optional replacement `total_invocation_count`.
    pub total_invocation_count: Option<u64>,
    /// Optional replacement `recorded_invocations` vector.
    pub recorded_invocations: Option<Vec<DiscoverySubstituteInvocationRecord>>,
}

/// Builds a valid [`DiscoveryPortSubstituteSnapshot`] defaulting to an idle `Dht` substitute in `Available` state.
#[must_use]
pub fn build_discovery_port_substitute_snapshot(
    overrides: DiscoveryPortSubstituteSnapshotOverrides,
) -> DiscoveryPortSubstituteSnapshot {
    DiscoveryPortSubstituteSnapshot {
        member: overrides.member.unwrap_or(DiscoveryIdentifier::Dht),
        active_state: overrides
            .active_state
            .unwrap_or(DiscoverySubstituteServiceState::Available),
        tracked_object_count: overrides.tracked_object_count.unwrap_or(0_usize),
        pending_scripted_steps: overrides.pending_scripted_steps.unwrap_or(0_usize),
        total_invocation_count: overrides.total_invocation_count.unwrap_or(0_u64),
        recorded_invocations: overrides.recorded_invocations.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_discovery_substitute_state_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoverySubstituteStateSummaryOverrides {
    /// Optional replacement [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional replacement active [`DiscoverySubstituteServiceMode`].
    pub active_mode: Option<DiscoverySubstituteServiceMode>,
    /// Optional replacement `tracked_object_count`.
    pub tracked_object_count: Option<usize>,
    /// Optional replacement `pending_scripted_steps`.
    pub pending_scripted_steps: Option<usize>,
}

/// Builds a valid [`DiscoverySubstituteStateSummary`] defaulting to an empty `Dht` substitute in `Available` mode.
#[must_use]
pub fn build_discovery_substitute_state_summary(
    overrides: DiscoverySubstituteStateSummaryOverrides,
) -> DiscoverySubstituteStateSummary {
    DiscoverySubstituteStateSummary {
        member: overrides.member.unwrap_or(DiscoveryIdentifier::Dht),
        active_mode: overrides
            .active_mode
            .unwrap_or(DiscoverySubstituteServiceMode::Available),
        tracked_object_count: overrides.tracked_object_count.unwrap_or(0_usize),
        pending_scripted_steps: overrides.pending_scripted_steps.unwrap_or(0_usize),
    }
}

/// Optional field overrides for [`build_set_discovery_substitute_state_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetDiscoverySubstituteStateParamsOverrides {
    /// Optional replacement target [`DiscoverySubstituteServiceState`].
    pub state: Option<DiscoverySubstituteServiceState>,
}

/// Builds valid [`SetDiscoverySubstituteStateParams`] defaulting to `Available`.
#[must_use]
pub fn build_set_discovery_substitute_state_params(
    overrides: SetDiscoverySubstituteStateParamsOverrides,
) -> SetDiscoverySubstituteStateParams {
    SetDiscoverySubstituteStateParams {
        state: overrides
            .state
            .unwrap_or(DiscoverySubstituteServiceState::Available),
    }
}

/// Optional field overrides for [`build_enqueue_discovery_substitute_steps_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnqueueDiscoverySubstituteStepsParamsOverrides {
    /// Optional replacement FIFO scripted step sequence.
    pub steps: Option<Vec<DiscoverySubstituteScriptedStep>>,
}

/// Builds valid [`EnqueueDiscoverySubstituteStepsParams`] defaulting to one `OneShot` `Available` step.
#[must_use]
pub fn build_enqueue_discovery_substitute_steps_params(
    overrides: EnqueueDiscoverySubstituteStepsParamsOverrides,
) -> EnqueueDiscoverySubstituteStepsParams {
    EnqueueDiscoverySubstituteStepsParams {
        steps: overrides.steps.unwrap_or_else(|| {
            vec![DiscoverySubstituteScriptedStep::OneShot {
                state: DiscoverySubstituteServiceState::Available,
            }]
        }),
    }
}

/// Optional field overrides for [`build_upsert_discovery_substitute_object_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpsertDiscoverySubstituteObjectParamsOverrides {
    /// Optional replacement swarm-object [`MerkleRoot`].
    pub object_root: Option<MerkleRoot>,
    /// Optional replacement [`DiscoverySubstituteObjectEntry`].
    pub entry: Option<DiscoverySubstituteObjectEntry>,
}

/// Builds valid [`UpsertDiscoverySubstituteObjectParams`] defaulting to `build_merkle_root` and `build_discovery_substitute_object_entry`.
#[must_use]
pub fn build_upsert_discovery_substitute_object_params(
    overrides: UpsertDiscoverySubstituteObjectParamsOverrides,
) -> UpsertDiscoverySubstituteObjectParams {
    UpsertDiscoverySubstituteObjectParams {
        object_root: overrides
            .object_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        entry: overrides.entry.unwrap_or_else(|| {
            build_discovery_substitute_object_entry(
                DiscoverySubstituteObjectEntryOverrides::default(),
            )
        }),
    }
}
