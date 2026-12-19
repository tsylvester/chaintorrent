//! Reusable `test-support` builders and function mocks for [`super::TransportPortSubstitute`] and [`super::run_transport_port_contract`].

use std::collections::BTreeSet;
use std::fmt::{Debug, Formatter};
use std::future::ready;

use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::piece_geometry::PieceIndex;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpointOverrides, SwarmLocatorKind, SwarmLocatorProduct,
    build_ipv4_peer_endpoint,
};

use crate::call::{
    RunTransportConsumerContractSuccessReturn, RunTransportConsumerContractSuccessReturnOverrides,
    RunTransportProducerContractSuccessReturn, RunTransportProducerContractSuccessReturnOverrides,
    TransportCallDeps, build_run_transport_consumer_contract_success_return,
    build_run_transport_producer_contract_success_return,
};
use crate::declaration::{
    AdmittedTransportHolderScopeParams, SwarmObjectTarget, SwarmObjectTargetOverrides,
    TransportDeclaration, TransportDeclarationOverrides, TransportExecutionContext,
    TransportExecutionContextOverrides, TransportFormSampleParams,
    TransportFormSampleParamsOverrides, TransportHolderOperationScope, TransportHolderScope,
    TransportIdentifier, TransportObjectKind, build_swarm_object_target,
    build_transport_declaration, build_transport_execution_context,
    build_transport_form_sample_params,
};
use crate::port::SharedTransportPort;

use super::interface::{
    InspectSubstituteTargetParams, InspectSubstituteTargetPayload, RunTransportPortContractDeps,
    RunTransportPortContractFuture, RunTransportPortContractParams,
    RunTransportPortContractPayload, RunTransportPortContractSuccessReturn,
    SetSubstituteServiceStateParams, SetSubstituteServiceStatePayload, SimulatedSwarmObjectKey,
    SubstituteTargetInspection, TransportPortSubstituteConstructorParams,
    TransportSubstituteServiceState,
};
use super::mock::{
    SimulatedSwarmObjectKeyOverrides, TransportSimulatedSwarmConstructorParamsOverrides,
    build_simulated_swarm_object_key, build_transport_simulated_swarm,
};
use super::{TransportPortSubstitute, TransportSimulatedSwarm};

const DEFAULT_PORT_CONTRACT_FINGERPRINT_KEY: &[u8] = b"chaintorrent-transport-port-fp-k";
const DEFAULT_VERIFIED_TRANSLATION_DETERMINISM_COUNT: usize = 3;
const DEFAULT_VERIFIED_MULTI_HOMED_OBJECT_COUNT: usize = 2;
const DEFAULT_VERIFIED_INCREMENTAL_WINDOW_COUNT: usize = 2;
const DEFAULT_VERIFIED_PIECE_CORRUPTION_REFUSAL_COUNT: usize = 1;
const DEFAULT_VERIFIED_RESUMABLE_INTERRUPTION_COUNT: usize = 1;
const DEFAULT_VERIFIED_HOLDER_SCOPE_REFUSAL_COUNT: usize = 3;

/// Optional field overrides for [`build_transport_port_substitute_constructor_params`] and [`build_transport_port_substitute`].
#[derive(Clone, Debug, Default)]
pub struct TransportPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`TransportDeclaration`].
    pub declaration: Option<TransportDeclaration>,
    /// Optional replacement `Option<TransportHolderScope>`.
    pub holder_scope: Option<Option<TransportHolderScope>>,
    /// Optional replacement initial [`TransportSubstituteServiceState`].
    pub initial_state: Option<TransportSubstituteServiceState>,
    /// Optional replacement [`TransportSimulatedSwarm`].
    pub simulated_swarm: Option<TransportSimulatedSwarm>,
}

/// Builds valid [`TransportPortSubstituteConstructorParams`] defaulting to `HealthySwarm` and an empty [`TransportSimulatedSwarm`].
#[must_use]
pub fn build_transport_port_substitute_constructor_params(
    overrides: TransportPortSubstituteConstructorParamsOverrides,
) -> TransportPortSubstituteConstructorParams {
    TransportPortSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_transport_declaration(TransportDeclarationOverrides::default())
        }),
        holder_scope: overrides.holder_scope.unwrap_or(None),
        initial_state: overrides
            .initial_state
            .unwrap_or(TransportSubstituteServiceState::HealthySwarm),
        simulated_swarm: overrides.simulated_swarm.unwrap_or_else(|| {
            build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides)
        }),
    }
}

/// Builds a stateful [`TransportPortSubstitute`] via [`TransportPortSubstitute::new`].
#[must_use]
pub fn build_transport_port_substitute(
    overrides: TransportPortSubstituteConstructorParamsOverrides,
) -> TransportPortSubstitute {
    TransportPortSubstitute::new(build_transport_port_substitute_constructor_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_set_substitute_service_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetSubstituteServiceStateParamsOverrides;

/// Builds [`SetSubstituteServiceStateParams`].
#[must_use]
pub fn build_set_substitute_service_state_params(
    overrides: SetSubstituteServiceStateParamsOverrides,
) -> SetSubstituteServiceStateParams {
    let _ = overrides;
    SetSubstituteServiceStateParams
}

/// Optional field overrides for [`build_set_substitute_service_state_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetSubstituteServiceStatePayloadOverrides {
    /// Optional replacement [`TransportSubstituteServiceState`].
    pub next_state: Option<TransportSubstituteServiceState>,
}

/// Builds [`SetSubstituteServiceStatePayload`] defaulting to [`TransportSubstituteServiceState::HealthySwarm`].
#[must_use]
pub fn build_set_substitute_service_state_payload(
    overrides: SetSubstituteServiceStatePayloadOverrides,
) -> SetSubstituteServiceStatePayload {
    SetSubstituteServiceStatePayload {
        next_state: overrides
            .next_state
            .unwrap_or(TransportSubstituteServiceState::HealthySwarm),
    }
}

/// Optional field overrides for [`build_inspect_substitute_target_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubstituteTargetParamsOverrides;

/// Builds [`InspectSubstituteTargetParams`].
#[must_use]
pub fn build_inspect_substitute_target_params(
    overrides: InspectSubstituteTargetParamsOverrides,
) -> InspectSubstituteTargetParams {
    let _ = overrides;
    InspectSubstituteTargetParams
}

/// Optional field overrides for [`build_inspect_substitute_target_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSubstituteTargetPayloadOverrides {
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
}

/// Builds [`InspectSubstituteTargetPayload`] defaulting to [`build_swarm_object_target`].
#[must_use]
pub fn build_inspect_substitute_target_payload(
    overrides: InspectSubstituteTargetPayloadOverrides,
) -> InspectSubstituteTargetPayload {
    InspectSubstituteTargetPayload {
        target: overrides
            .target
            .unwrap_or_else(|| build_swarm_object_target(SwarmObjectTargetOverrides::default())),
    }
}

/// Optional field overrides for [`build_substitute_target_inspection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteTargetInspectionOverrides {
    /// Optional replacement [`SimulatedSwarmObjectKey`].
    pub object_key: Option<SimulatedSwarmObjectKey>,
    /// Optional replacement `staged_in_swarm` flag.
    pub staged_in_swarm: Option<bool>,
    /// Optional replacement cumulative staged piece count.
    pub staged_piece_count: Option<u64>,
    /// Optional replacement `complete_object_staged` flag.
    pub complete_object_staged: Option<bool>,
    /// Optional replacement registered [`SwarmLocatorProduct`] vector.
    pub registered_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement locally verified [`PieceIndex`] set.
    pub locally_verified_piece_indices: Option<BTreeSet<PieceIndex>>,
    /// Optional replacement `locally_verified_empty_root_leaf` flag.
    pub locally_verified_empty_root_leaf: Option<bool>,
    /// Optional replacement recorded invocation count.
    pub recorded_invocation_count: Option<u64>,
}

/// Builds a [`SubstituteTargetInspection`] defaulting to an unstaged target snapshot.
#[must_use]
pub fn build_substitute_target_inspection(
    overrides: SubstituteTargetInspectionOverrides,
) -> SubstituteTargetInspection {
    SubstituteTargetInspection {
        object_key: overrides.object_key.unwrap_or_else(|| {
            build_simulated_swarm_object_key(SimulatedSwarmObjectKeyOverrides::default())
        }),
        staged_in_swarm: overrides.staged_in_swarm.unwrap_or(false),
        staged_piece_count: overrides.staged_piece_count.unwrap_or(0),
        complete_object_staged: overrides.complete_object_staged.unwrap_or(false),
        registered_locators: overrides.registered_locators.unwrap_or_default(),
        locally_verified_piece_indices: overrides
            .locally_verified_piece_indices
            .unwrap_or_default(),
        locally_verified_empty_root_leaf: overrides
            .locally_verified_empty_root_leaf
            .unwrap_or(false),
        recorded_invocation_count: overrides.recorded_invocation_count.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_run_transport_port_contract_deps`] (required collaborator ports are passed as leading handed parameters in declared field order).
#[derive(Clone, Default)]
pub struct RunTransportPortContractDepsOverrides {
    /// Optional replacement `Option<SharedTransportPort>` companion seeder handle.
    pub peer_seed_port: Option<Option<SharedTransportPort>>,
}

impl Debug for RunTransportPortContractDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let override_has_port = self.peer_seed_port.as_ref().map(Option::is_some);
        f.debug_struct("RunTransportPortContractDepsOverrides")
            .field("peer_seed_port", &override_has_port)
            .finish()
    }
}

/// Builds [`RunTransportPortContractDeps`] over handed collaborator port handles in declared field order.
#[must_use]
pub fn build_run_transport_port_contract_deps(
    call_deps: TransportCallDeps,
    corrupted_piece_port: SharedTransportPort,
    interrupted_transfer_port: SharedTransportPort,
    narrowed_scope_port: SharedTransportPort,
    overrides: RunTransportPortContractDepsOverrides,
) -> RunTransportPortContractDeps {
    RunTransportPortContractDeps {
        call_deps,
        peer_seed_port: overrides.peer_seed_port.unwrap_or(None),
        corrupted_piece_port,
        interrupted_transfer_port,
        narrowed_scope_port,
    }
}

/// Optional field overrides for [`build_run_transport_port_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportPortContractParamsOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement [`TransportDeclaration`].
    pub declaration: Option<TransportDeclaration>,
    /// Optional replacement `Option<TransportHolderScope>`.
    pub holder_scope: Option<Option<TransportHolderScope>>,
    /// Optional replacement narrowed [`TransportHolderScope`].
    pub narrowed_holder_scope: Option<TransportHolderScope>,
    /// Optional replacement [`TransportFormSampleParams`].
    pub sample_params: Option<TransportFormSampleParams>,
}

/// Builds valid [`RunTransportPortContractParams`] keeping `declaration.identifier()` aligned with `identifier` and defaulting `narrowed_holder_scope` to a `TranslationOnly` scope that strictly restricts `declaration`.
#[must_use]
pub fn build_run_transport_port_contract_params(
    overrides: RunTransportPortContractParamsOverrides,
) -> RunTransportPortContractParams {
    let identifier = overrides.identifier.unwrap_or(TransportIdentifier::Rqbit);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_transport_declaration(TransportDeclarationOverrides {
            identifier: Some(identifier),
            ..Default::default()
        })
    });
    let first_object_kind = declaration
        .accepted_object_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(TransportObjectKind::DeploymentCiphertext);
    let first_locator_kind = declaration
        .accepted_locator_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmLocatorKind::BitTorrentV1);
    let narrowed_holder_scope = overrides.narrowed_holder_scope.unwrap_or_else(|| {
        TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
            operation_scope: TransportHolderOperationScope::TranslationOnly,
            first_object_kind,
            additional_object_kinds: BTreeSet::new(),
            first_locator_kind,
            additional_locator_kinds: BTreeSet::new(),
        })
    });
    RunTransportPortContractParams {
        identifier,
        declaration,
        holder_scope: overrides.holder_scope.unwrap_or(None),
        narrowed_holder_scope,
        sample_params: overrides.sample_params.unwrap_or_else(|| {
            build_transport_form_sample_params(TransportFormSampleParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_run_transport_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunTransportPortContractPayloadOverrides {
    /// Optional replacement [`TransportExecutionContext`].
    pub execution_context: Option<TransportExecutionContext>,
    /// Optional replacement arrival-ordered [`CandidatePeerEndpoint`] seeder endpoints.
    pub seed_peer_endpoints: Option<Vec<CandidatePeerEndpoint>>,
    /// Optional replacement `KMAC256` PRF key byte vector.
    pub fingerprint_digest_key: Option<Vec<u8>>,
    /// Optional replacement `Option<SecretWrapper>` fingerprint secret context.
    pub fingerprint_secret_context: Option<Option<SecretWrapper>>,
}

/// Builds valid [`RunTransportPortContractPayload`] composing [`build_secret_wrapper`] from [`boundary_wrappers::secret_wrapper`].
#[must_use]
pub fn build_run_transport_port_contract_payload(
    overrides: RunTransportPortContractPayloadOverrides,
) -> RunTransportPortContractPayload {
    RunTransportPortContractPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_transport_execution_context(TransportExecutionContextOverrides::default())
        }),
        seed_peer_endpoints: overrides.seed_peer_endpoints.unwrap_or_else(|| {
            vec![CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                Ipv4PeerEndpointOverrides::default(),
            ))]
        }),
        fingerprint_digest_key: overrides
            .fingerprint_digest_key
            .unwrap_or_else(|| DEFAULT_PORT_CONTRACT_FINGERPRINT_KEY.to_vec()),
        fingerprint_secret_context: overrides.fingerprint_secret_context.unwrap_or_else(|| {
            Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_run_transport_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportPortContractSuccessReturnOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement [`RunTransportProducerContractSuccessReturn`].
    pub producer_summary: Option<RunTransportProducerContractSuccessReturn>,
    /// Optional replacement [`RunTransportConsumerContractSuccessReturn`].
    pub consumer_summary: Option<RunTransportConsumerContractSuccessReturn>,
    /// Optional replacement verified translation-determinism count.
    pub verified_translation_determinism_count: Option<usize>,
    /// Optional replacement verified multi-homed shared-object count.
    pub verified_multi_homed_object_count: Option<usize>,
    /// Optional replacement verified incremental-window count.
    pub verified_incremental_window_count: Option<usize>,
    /// Optional replacement verified piece-corruption refusal count.
    pub verified_piece_corruption_refusal_count: Option<usize>,
    /// Optional replacement verified resumable-interruption count.
    pub verified_resumable_interruption_count: Option<usize>,
    /// Optional replacement verified holder-scope refusal count.
    pub verified_holder_scope_refusal_count: Option<usize>,
}

/// Builds [`RunTransportPortContractSuccessReturn`] with documented positive defaults.
#[must_use]
pub fn build_run_transport_port_contract_success_return(
    overrides: RunTransportPortContractSuccessReturnOverrides,
) -> RunTransportPortContractSuccessReturn {
    let identifier = overrides.identifier.unwrap_or(TransportIdentifier::Rqbit);
    RunTransportPortContractSuccessReturn {
        identifier,
        producer_summary: overrides.producer_summary.unwrap_or_else(|| {
            build_run_transport_producer_contract_success_return(
                RunTransportProducerContractSuccessReturnOverrides {
                    identifier: Some(identifier),
                    ..Default::default()
                },
            )
        }),
        consumer_summary: overrides.consumer_summary.unwrap_or_else(|| {
            build_run_transport_consumer_contract_success_return(
                RunTransportConsumerContractSuccessReturnOverrides {
                    identifier: Some(identifier),
                    ..Default::default()
                },
            )
        }),
        verified_translation_determinism_count: overrides
            .verified_translation_determinism_count
            .unwrap_or(DEFAULT_VERIFIED_TRANSLATION_DETERMINISM_COUNT),
        verified_multi_homed_object_count: overrides
            .verified_multi_homed_object_count
            .unwrap_or(DEFAULT_VERIFIED_MULTI_HOMED_OBJECT_COUNT),
        verified_incremental_window_count: overrides
            .verified_incremental_window_count
            .unwrap_or(DEFAULT_VERIFIED_INCREMENTAL_WINDOW_COUNT),
        verified_piece_corruption_refusal_count: overrides
            .verified_piece_corruption_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_PIECE_CORRUPTION_REFUSAL_COUNT),
        verified_resumable_interruption_count: overrides
            .verified_resumable_interruption_count
            .unwrap_or(DEFAULT_VERIFIED_RESUMABLE_INTERRUPTION_COUNT),
        verified_holder_scope_refusal_count: overrides
            .verified_holder_scope_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_HOLDER_SCOPE_REFUSAL_COUNT),
    }
}

/// Production-signature function mock matching [`super::RunTransportPortContractFn`].
pub fn mock_run_transport_port_contract<'a>(
    _deps: &'a RunTransportPortContractDeps,
    _params: RunTransportPortContractParams,
    _payload: RunTransportPortContractPayload,
) -> RunTransportPortContractFuture<'a> {
    Box::pin(ready(Ok(build_run_transport_port_contract_success_return(
        RunTransportPortContractSuccessReturnOverrides::default(),
    ))))
}
