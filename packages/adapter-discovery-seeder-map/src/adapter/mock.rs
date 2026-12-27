//! Reusable `#[cfg(any(test, feature = "test-support"))]` `<Type>Overrides`, `build_<type>`
//! builders, production-signature `mock_validate_chain_deployment_locators`, controllable
//! [`StubSeederMapOverlayResolver`], and re-exported [`SeederMapDiscoveryContractFixture`]
//! for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use chain_port::call::{
    ChainCallDeps, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParamsOverrides,
    build_chain_endpoint_ordinal,
};
use chain_port::declaration::{
    ChainOperation, ChainStagePlanParams, ChainStagePlanParamsOverrides,
    ReadDeploymentAndLocatorsInputForms, ReadDeploymentAndLocatorsInputFormsOverrides,
    build_chain_stage_plan_params, build_read_deployment_and_locators_input_forms,
};
use chain_port::ledger_views::ChainIdentifier;
use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorProduct, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorTargetView, SwarmLocatorViewOverrides, build_swarm_locator_product,
    build_swarm_locator_view,
};

use crate::settings::{
    DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
    SeederMapDiscoverySettings,
};

use super::interface::{
    ISeederMapOverlayResolver, OverlaySeederMapResolverParams, SeederMapDiscoveryAdapter,
    SeederMapDiscoveryAdapterConstructorParams, SeederMapOverlayResolveFuture,
    SeederMapOverlayResolveParams, SeederMapOverlayResolvePayload, SeederMapOverlayResolveReturn,
    SeederMapOverlayResolverHandle, ValidateChainDeploymentLocatorsDeps,
    ValidateChainDeploymentLocatorsParams, ValidateChainDeploymentLocatorsPayload,
    ValidateChainDeploymentLocatorsReturn, ValidatedChainDeploymentLocators,
};

pub use super::mock_fixture::{
    SeederMapDiscoveryContractFixture, SeederMapDiscoveryContractFixtureBundle,
    build_seeder_map_contract_fixture_bundle,
};

/// Default valid overlay relay URI used across `test-support` builders and fixtures.
pub const DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI: &str = "https://relay.chaintorrent.example:443";

/// Builds a default deployment-scoped ciphertext [`SwarmLocatorProduct`] aligned to `(deployment_id, object_root)`.
#[must_use]
pub(super) fn build_default_deployment_locator(
    deployment_id: DeploymentId,
    object_root: MerkleRoot,
) -> SwarmLocatorProduct {
    let form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: object_root.scheme_id(),
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let view = build_swarm_locator_view(SwarmLocatorViewOverrides {
        target: Some(SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id,
            object_root,
        }),
        addressing: None,
    });
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(view),
    })
}

/// Builds a default `OverlayRelay` [`CandidatePeerEndpoint`] with a deterministic non-zero `64`-byte `endpoint_id`.
#[must_use]
pub(super) fn build_default_overlay_endpoint(seed_byte: u8) -> CandidatePeerEndpoint {
    let fill = if seed_byte == 0 { 0x42_u8 } else { seed_byte };
    CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
        endpoint_id: [fill; OVERLAY_ENDPOINT_ID_BYTES],
        relay_uri: DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI.to_owned(),
    })
}

/// Optional field overrides for [`build_validate_chain_deployment_locators_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateChainDeploymentLocatorsDepsOverrides;

/// Builds a valid [`ValidateChainDeploymentLocatorsDeps`].
#[must_use]
pub const fn build_validate_chain_deployment_locators_deps(
    _overrides: ValidateChainDeploymentLocatorsDepsOverrides,
) -> ValidateChainDeploymentLocatorsDeps {
    ValidateChainDeploymentLocatorsDeps {}
}

/// Optional field overrides for [`build_validate_chain_deployment_locators_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateChainDeploymentLocatorsParamsOverrides {
    /// Optional replacement `expected_deployment_id`.
    pub expected_deployment_id: Option<DeploymentId>,
    /// Optional replacement `expected_object_root`.
    pub expected_object_root: Option<MerkleRoot>,
    /// Optional replacement `expected_parameter_set_digest` (`None` defaults to `None`).
    pub expected_parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `max_deployment_locators_per_query`.
    pub max_deployment_locators_per_query: Option<u8>,
}

/// Builds valid [`ValidateChainDeploymentLocatorsParams`].
#[must_use]
pub fn build_validate_chain_deployment_locators_params(
    overrides: ValidateChainDeploymentLocatorsParamsOverrides,
) -> ValidateChainDeploymentLocatorsParams {
    ValidateChainDeploymentLocatorsParams {
        expected_deployment_id: overrides.expected_deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        expected_object_root: overrides.expected_object_root.unwrap_or_else(|| {
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: None,
            })
        }),
        expected_parameter_set_digest: overrides.expected_parameter_set_digest.unwrap_or(None),
        max_deployment_locators_per_query: overrides
            .max_deployment_locators_per_query
            .unwrap_or(DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY),
    }
}

/// Optional field overrides for [`build_validated_chain_deployment_locators`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedChainDeploymentLocatorsOverrides {
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `truncated`.
    pub truncated: Option<bool>,
}

/// Builds valid [`ValidatedChainDeploymentLocators`].
#[must_use]
pub fn build_validated_chain_deployment_locators(
    overrides: ValidatedChainDeploymentLocatorsOverrides,
) -> ValidatedChainDeploymentLocators {
    let locators = overrides.locators.unwrap_or_else(|| {
        let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
        let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: None,
        });
        vec![build_default_deployment_locator(dep_id, root)]
    });
    ValidatedChainDeploymentLocators {
        locators,
        truncated: overrides.truncated.unwrap_or(false),
    }
}

/// Production-signature function mock matching [`super::ValidateChainDeploymentLocatorsFn`].
pub fn mock_validate_chain_deployment_locators(
    _deps: &ValidateChainDeploymentLocatorsDeps,
    params: ValidateChainDeploymentLocatorsParams,
    _payload: ValidateChainDeploymentLocatorsPayload<'_>,
) -> ValidateChainDeploymentLocatorsReturn {
    Ok(ValidatedChainDeploymentLocators {
        locators: vec![build_default_deployment_locator(
            params.expected_deployment_id,
            params.expected_object_root,
        )],
        truncated: false,
    })
}

/// Optional field overrides for [`build_seeder_map_overlay_resolve_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeederMapOverlayResolveParamsOverrides {
    /// Optional replacement `max_candidates`.
    pub max_candidates: Option<usize>,
    /// Optional replacement `remaining_deadline_millis`.
    pub remaining_deadline_millis: Option<u64>,
}

/// Builds valid [`SeederMapOverlayResolveParams`].
#[must_use]
pub fn build_seeder_map_overlay_resolve_params(
    overrides: SeederMapOverlayResolveParamsOverrides,
) -> SeederMapOverlayResolveParams {
    SeederMapOverlayResolveParams {
        max_candidates: overrides
            .max_candidates
            .unwrap_or(DEFAULT_MAX_CANDIDATES_PER_QUERY),
        remaining_deadline_millis: overrides.remaining_deadline_millis.unwrap_or(5_000_u64),
    }
}

/// Optional field overrides for [`build_seeder_map_overlay_resolve_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeederMapOverlayResolvePayloadOverrides {
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `parameter_set_digest` (`None` defaults to `None`).
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `object_root`.
    pub object_root: Option<MerkleRoot>,
    /// Optional replacement `authenticated_locators`.
    pub authenticated_locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds valid [`SeederMapOverlayResolvePayload`].
#[must_use]
pub fn build_seeder_map_overlay_resolve_payload(
    overrides: SeederMapOverlayResolvePayloadOverrides,
) -> SeederMapOverlayResolvePayload {
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let object_root = overrides.object_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: None,
        })
    });
    let authenticated_locators = overrides.authenticated_locators.unwrap_or_else(|| {
        vec![build_default_deployment_locator(
            deployment_id.clone(),
            object_root,
        )]
    });
    SeederMapOverlayResolvePayload {
        deployment_id,
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or(None),
        object_root,
        authenticated_locators,
    }
}

/// Optional field overrides for [`build_overlay_seeder_map_resolver_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlaySeederMapResolverParamsOverrides {
    /// Optional replacement `overlay_relay_uris`.
    pub overlay_relay_uris: Option<Vec<String>>,
}

/// Builds valid [`OverlaySeederMapResolverParams`].
#[must_use]
pub fn build_overlay_seeder_map_resolver_params(
    overrides: OverlaySeederMapResolverParamsOverrides,
) -> OverlaySeederMapResolverParams {
    OverlaySeederMapResolverParams {
        overlay_relay_uris: overrides
            .overlay_relay_uris
            .unwrap_or_else(|| vec![DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI.to_owned()]),
    }
}

/// Optional field overrides for [`build_seeder_map_discovery_adapter_constructor_params`] and [`build_seeder_map_discovery_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoveryAdapterConstructorParamsOverrides {
    /// Optional replacement admitted [`SeederMapDiscoverySettings`].
    pub settings: Option<SeederMapDiscoverySettings>,
    /// Optional replacement [`ChainIdentifier`].
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ChainEndpointOrdinal`].
    pub chain_endpoint_ordinal: Option<ChainEndpointOrdinal>,
    /// Optional replacement `current_reference_plan_params`.
    pub current_reference_plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `deployment_locators_plan_params`.
    pub deployment_locators_plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `deployment_locators_input_forms`.
    pub deployment_locators_input_forms: Option<ReadDeploymentAndLocatorsInputForms>,
    /// Optional replacement [`ClockIdentifier`].
    pub clock_identifier: Option<ClockIdentifier>,
}

/// Builds valid [`SeederMapDiscoveryAdapterConstructorParams`] taking handed `chain_deps`, `clock_deps`, and `overlay_resolver` ahead of `overrides`.
#[must_use]
pub fn build_seeder_map_discovery_adapter_constructor_params(
    chain_deps: ChainCallDeps,
    clock_deps: CallClockDeps,
    overlay_resolver: SeederMapOverlayResolverHandle,
    overrides: SeederMapDiscoveryAdapterConstructorParamsOverrides,
) -> SeederMapDiscoveryAdapterConstructorParams {
    let settings = overrides
        .settings
        .unwrap_or_else(SeederMapDiscoverySettings::defaults);
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    let chain_endpoint_ordinal = overrides.chain_endpoint_ordinal.unwrap_or_else(|| {
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
    });
    let min_tier = settings.minimum_settlement_tier();
    let current_reference_plan_params =
        overrides.current_reference_plan_params.unwrap_or_else(|| {
            build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::CurrentSettlementReference),
                expected_chain: Some(chain_identifier),
                minimum_settlement_tier: Some(min_tier),
                is_priced_deployment: Some(false),
                expected_hash_card_form: Some(None),
                ..ChainStagePlanParamsOverrides::default()
            })
        });
    let deployment_locators_plan_params =
        overrides
            .deployment_locators_plan_params
            .unwrap_or_else(|| {
                build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::ReadDeploymentAndLocators),
                    expected_chain: Some(chain_identifier),
                    minimum_settlement_tier: Some(min_tier),
                    is_priced_deployment: Some(false),
                    expected_hash_card_form: Some(None),
                    ..ChainStagePlanParamsOverrides::default()
                })
            });
    let deployment_locators_input_forms =
        overrides
            .deployment_locators_input_forms
            .unwrap_or_else(|| {
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        chain_identifier: Some(chain_identifier),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                )
            });
    let clock_identifier = overrides
        .clock_identifier
        .unwrap_or(ClockIdentifier::OsClock);
    SeederMapDiscoveryAdapterConstructorParams {
        settings,
        chain_identifier,
        chain_endpoint_ordinal,
        current_reference_plan_params,
        deployment_locators_plan_params,
        deployment_locators_input_forms,
        chain_deps,
        clock_identifier,
        clock_deps,
        overlay_resolver,
    }
}

/// Builds a validated [`SeederMapDiscoveryAdapter`] taking handed `chain_deps`, `clock_deps`, and `overlay_resolver` ahead of `overrides`.
#[must_use]
pub fn build_seeder_map_discovery_adapter(
    chain_deps: ChainCallDeps,
    clock_deps: CallClockDeps,
    overlay_resolver: SeederMapOverlayResolverHandle,
    overrides: SeederMapDiscoveryAdapterConstructorParamsOverrides,
) -> SeederMapDiscoveryAdapter {
    SeederMapDiscoveryAdapter::try_new(build_seeder_map_discovery_adapter_constructor_params(
        chain_deps,
        clock_deps,
        overlay_resolver,
        overrides,
    ))
    .expect("built SeederMapDiscoveryAdapterConstructorParams must construct a valid adapter")
}

#[derive(Debug)]
struct StubOverlayResolverState {
    default_endpoints: Vec<CandidatePeerEndpoint>,
    endpoints_by_root: BTreeMap<MerkleRoot, Vec<CandidatePeerEndpoint>>,
    queued_outcomes: VecDeque<SeederMapOverlayResolveReturn>,
    recorded_payloads: Vec<SeederMapOverlayResolvePayload>,
    recorded_params: Vec<SeederMapOverlayResolveParams>,
}

/// Controllable in-memory [`ISeederMapOverlayResolver`] substitute for deterministic unit, retry, deadline, telemetry, and contract tests.
#[derive(Clone, Debug)]
pub struct StubSeederMapOverlayResolver {
    state: Arc<Mutex<StubOverlayResolverState>>,
}

impl StubSeederMapOverlayResolver {
    /// Constructs a stub resolver returning `default_endpoints` whenever no per-root or queued outcome overrides it.
    #[must_use]
    pub fn with_default_endpoints(default_endpoints: Vec<CandidatePeerEndpoint>) -> Self {
        Self {
            state: Arc::new(Mutex::new(StubOverlayResolverState {
                default_endpoints,
                endpoints_by_root: BTreeMap::new(),
                queued_outcomes: VecDeque::new(),
                recorded_payloads: Vec::new(),
                recorded_params: Vec::new(),
            })),
        }
    }

    /// Replaces the default fallback endpoint list.
    pub fn set_default_endpoints(&self, endpoints: Vec<CandidatePeerEndpoint>) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.default_endpoints = endpoints;
    }

    /// Sets the endpoint list returned for a specific target [`MerkleRoot`].
    pub fn set_endpoints_for_root(
        &self,
        object_root: MerkleRoot,
        endpoints: Vec<CandidatePeerEndpoint>,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.endpoints_by_root.insert(object_root, endpoints);
    }

    /// Enqueues a one-shot FIFO resolution outcome (success or error) consumed on the next call.
    pub fn enqueue_outcome(&self, outcome: SeederMapOverlayResolveReturn) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.queued_outcomes.push_back(outcome);
    }

    /// Clears per-root overrides and queued outcomes while keeping default endpoints intact.
    pub fn clear_overrides(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.endpoints_by_root.clear();
        guard.queued_outcomes.clear();
    }

    /// Returns a cloned snapshot of all recorded [`SeederMapOverlayResolvePayload`] calls.
    #[must_use]
    pub fn recorded_payloads(&self) -> Vec<SeederMapOverlayResolvePayload> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.recorded_payloads.clone()
    }

    /// Returns a cloned snapshot of all recorded [`SeederMapOverlayResolveParams`] calls.
    #[must_use]
    pub fn recorded_params(&self) -> Vec<SeederMapOverlayResolveParams> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.recorded_params.clone()
    }
}

impl ISeederMapOverlayResolver for StubSeederMapOverlayResolver {
    fn resolve_overlay_peers<'a>(
        &'a self,
        params: SeederMapOverlayResolveParams,
        payload: SeederMapOverlayResolvePayload,
    ) -> SeederMapOverlayResolveFuture<'a> {
        let outcome = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.recorded_params.push(params);
            guard.recorded_payloads.push(payload.clone());
            if let Some(queued) = guard.queued_outcomes.pop_front() {
                queued
            } else if let Some(endpoints) = guard.endpoints_by_root.get(&payload.object_root) {
                Ok(endpoints.clone())
            } else {
                Ok(guard.default_endpoints.clone())
            }
        };
        Box::pin(std::future::ready(outcome))
    }
}
