//! Reusable `#[cfg(any(test, feature = "test-support"))]` [`SeederMapDiscoveryContractFixture`]
//! implementing `IDiscoveryContractFixture` and `IDiscoveryPortContractHarness` for deterministic
//! `discovery-port` producer, consumer, and port-contract verification of [`SeederMapDiscoveryAdapter`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParamsOverrides,
    ChainEndpointOrdinalConstructorParamsOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps,
    build_chain_endpoint_ordinal, build_chain_registered_endpoint,
};
use chain_port::declaration::{
    ChainOperation, ChainStagePlanParamsOverrides, ReadDeploymentAndLocatorsInputForms,
    ReadDeploymentAndLocatorsInputFormsOverrides, build_chain_stage_plan_params,
    build_read_deployment_and_locators_input_forms,
};
use chain_port::ledger_views::{
    ChainIdentifier, DeploymentLedgerRecordView, SettlementReference, SettlementReferenceOverrides,
    build_settlement_reference,
};
use chain_port::port::IChainPort;
use chain_port::port_substitute::{
    ChainPortSubstitute, ChainPortSubstituteOverrides, ChainSubstituteActivePosture,
    ChainSubstituteInitialStateOverrides, ConfigureEndpointPostureParams,
    ConfigureEndpointPosturePayload, UpsertLedgerRecordsParams, UpsertLedgerRecordsPayload,
    UpsertLedgerRecordsPayloadOverrides, build_chain_port_substitute,
    build_chain_substitute_initial_state, build_upsert_ledger_records_payload,
};
use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    RetryBackoffBounds, RetryBackoffBoundsParams, build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use discovery_port::acceptance::SeederMapChainServiceForms;
use discovery_port::call::{
    DiscoveryContractSeedQuery, IDiscoveryContractFixture, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload, SeedDiscoveryContractQueryReturn,
    SeedDiscoveryContractQuerySuccessReturn,
};
use discovery_port::error::{DiscoveryDisposition, DiscoveryError};
use discovery_port::port::IDiscoveryPort;
use discovery_port::port_substitute::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryOuterEdgeFault, DiscoveryPortContractScenario, IDiscoveryPortContractHarness,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::swarm_locators::{CandidatePeerEndpoint, SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS;
use crate::error::{
    CallDeadlineExpiredParams, DeploymentLocatorQueryRefusalParams, SeederMapDiscoveryError,
};
use crate::settings::SeederMapDiscoverySettings;

use super::interface::SeederMapDiscoveryAdapter;
use super::mock::{
    SeederMapDiscoveryAdapterConstructorParamsOverrides, StubSeederMapOverlayResolver,
    build_default_overlay_endpoint, build_seeder_map_discovery_adapter,
};
use super::mock_chain_port::{
    FixtureChainPort, build_deployment_record_for_root, build_deployment_record_for_seed,
};

/// Deterministic `IDiscoveryContractFixture` and `IDiscoveryPortContractHarness` driving a live
/// [`SeederMapDiscoveryAdapter`] backed by [`ChainPortSubstitute`], [`ClockPortSubstitute`], and
/// [`StubSeederMapOverlayResolver`].
#[derive(Clone)]
pub struct SeederMapDiscoveryContractFixture {
    chain_substitute: Arc<ChainPortSubstitute>,
    chain_port: Arc<FixtureChainPort>,
    tier_references: Vec<SettlementReference>,
    announced_root: Arc<Mutex<Option<MerkleRoot>>>,
    overlay_stub: StubSeederMapOverlayResolver,
}

impl std::fmt::Debug for SeederMapDiscoveryContractFixture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeederMapDiscoveryContractFixture")
            .field("tier_references_count", &self.tier_references.len())
            .finish_non_exhaustive()
    }
}

impl SeederMapDiscoveryContractFixture {
    /// Returns the matching [`SeederMapChainServiceForms`] expected by `discovery-port` contract runners.
    #[must_use]
    pub fn chain_service_forms() -> SeederMapChainServiceForms {
        SeederMapChainServiceForms {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            available_settlement_tiers: SettlementTierIdentifier::ALL.into_iter().collect(),
            emitted_chain_locator_forms: SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS
                .into_iter()
                .map(|form| form.to_swarm_locator_form())
                .collect(),
        }
    }

    fn seed_deployment_record(&self, seed_query: &DiscoveryContractSeedQuery) {
        let deployments: Vec<DeploymentLedgerRecordView> = self
            .tier_references
            .iter()
            .copied()
            .map(|reference| build_deployment_record_for_seed(reference, seed_query))
            .collect();
        let payload = build_upsert_ledger_records_payload(UpsertLedgerRecordsPayloadOverrides {
            deployments: Some(deployments),
            ..UpsertLedgerRecordsPayloadOverrides::default()
        });
        let _ = self.chain_substitute.upsert_ledger_records(
            UpsertLedgerRecordsParams {
                expected_chain: ChainIdentifier::Base,
            },
            payload,
        );
    }

    fn seed_deployment_record_for_root(&self, object_root: MerkleRoot) {
        let deployments: Vec<DeploymentLedgerRecordView> = self
            .tier_references
            .iter()
            .copied()
            .map(|reference| build_deployment_record_for_root(reference, object_root))
            .collect();
        let payload = build_upsert_ledger_records_payload(UpsertLedgerRecordsPayloadOverrides {
            deployments: Some(deployments),
            ..UpsertLedgerRecordsPayloadOverrides::default()
        });
        let _ = self.chain_substitute.upsert_ledger_records(
            UpsertLedgerRecordsParams {
                expected_chain: ChainIdentifier::Base,
            },
            payload,
        );
    }

    fn set_chain_posture(&self, posture: ChainSubstituteActivePosture) {
        let _ = self.chain_substitute.configure_endpoint_posture(
            ConfigureEndpointPostureParams {
                expected_chain: ChainIdentifier::Base,
            },
            ConfigureEndpointPosturePayload { posture },
        );
    }
}

impl IDiscoveryContractFixture for SeederMapDiscoveryContractFixture {
    fn seed_query(
        &self,
        _params: SeedDiscoveryContractQueryParams,
        payload: SeedDiscoveryContractQueryPayload,
    ) -> SeedDiscoveryContractQueryReturn {
        self.set_chain_posture(ChainSubstituteActivePosture::HealthyCanonical);
        match payload.seed_query {
            Some(seed_query) => {
                self.seed_deployment_record(&seed_query);
                self.overlay_stub.set_endpoints_for_root(
                    seed_query.expected_object_root,
                    vec![build_default_overlay_endpoint(0x42_u8)],
                );
                Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: true })
            }
            None => Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: false }),
        }
    }
}

impl IDiscoveryPortContractHarness for SeederMapDiscoveryContractFixture {
    fn apply_scenario(
        &self,
        _params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn {
        match payload.scenario {
            DiscoveryPortContractScenario::ResetAvailable => {
                self.set_chain_posture(ChainSubstituteActivePosture::HealthyCanonical);
                self.chain_port.clear_one_shot_deployments();
                *self
                    .announced_root
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                self.overlay_stub.clear_overrides();
                self.overlay_stub
                    .set_default_endpoints(vec![build_default_overlay_endpoint(0x42_u8)]);
            }
            DiscoveryPortContractScenario::EmptySwarm { object_root } => {
                self.set_chain_posture(ChainSubstituteActivePosture::HealthyCanonical);
                let active_announced = *self
                    .announced_root
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(seed_query) = payload.seed_query.as_ref() {
                    self.seed_deployment_record(seed_query);
                } else if active_announced.is_some_and(|r| r != object_root) {
                    let record =
                        build_deployment_record_for_root(self.tier_references[0], object_root);
                    self.chain_port.enqueue_one_shot_deployment(record);
                } else {
                    self.seed_deployment_record_for_root(object_root);
                }
                self.overlay_stub
                    .set_endpoints_for_root(object_root, Vec::new());
            }
            DiscoveryPortContractScenario::AnnouncedSwarm {
                object_root,
                endpoints,
            } => {
                self.set_chain_posture(ChainSubstituteActivePosture::HealthyCanonical);
                *self
                    .announced_root
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(object_root);
                if let Some(seed_query) = payload.seed_query.as_ref() {
                    self.seed_deployment_record(seed_query);
                } else {
                    self.seed_deployment_record_for_root(object_root);
                }
                self.overlay_stub
                    .set_endpoints_for_root(object_root, endpoints.endpoints().to_vec());
            }
            DiscoveryPortContractScenario::OuterEdgeFault(fault) => {
                self.set_chain_posture(ChainSubstituteActivePosture::HealthyCanonical);
                let err = match fault {
                    DiscoveryOuterEdgeFault::TransportUnavailable
                    | DiscoveryOuterEdgeFault::RequestDeadlineElapsed => {
                        SeederMapDiscoveryError::call_deadline_expired(CallDeadlineExpiredParams {
                            clock_operation:
                                clock_port::declaration::ClockOperationKind::MonotonicSample,
                            deadline_millis: 5_000_u64,
                        })
                    }
                    DiscoveryOuterEdgeFault::RemoteTargetRefusal
                    | DiscoveryOuterEdgeFault::RemoteProtocolCorruption => {
                        SeederMapDiscoveryError::deployment_locator_query_refusal(
                            DeploymentLocatorQueryRefusalParams {
                                chain_operation: ChainOperation::ReadDeploymentAndLocators,
                            },
                        )
                    }
                };
                self.overlay_stub.enqueue_outcome(Err(err));
            }
        }
        Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
    }
}

/// Wired contract-fixture bundle pairing a live [`SeederMapDiscoveryAdapter`] with its controllable
/// [`ChainPortSubstitute`], [`ClockPortSubstitute`], [`StubSeederMapOverlayResolver`], and
/// [`SeederMapDiscoveryContractFixture`].
pub struct SeederMapDiscoveryContractFixtureBundle {
    /// Live [`SeederMapDiscoveryAdapter`] wrapped behind `Arc<dyn IDiscoveryPort>`.
    pub adapter: Arc<SeederMapDiscoveryAdapter>,
    /// Cohesive fixture implementing both `IDiscoveryContractFixture` and `IDiscoveryPortContractHarness`.
    pub fixture: Arc<SeederMapDiscoveryContractFixture>,
    /// Underlying controllable `chain-port` substitute.
    pub chain_substitute: Arc<ChainPortSubstitute>,
    /// Underlying controllable `clock-port` substitute.
    pub clock_substitute: ClockPortSubstitute,
    /// Underlying controllable overlay-resolver substitute.
    pub overlay_stub: StubSeederMapOverlayResolver,
    /// Canonical settlement head reference seeded on `chain_substitute`.
    pub head_reference: SettlementReference,
}

/// Builds a deterministic [`SeederMapDiscoveryContractFixtureBundle`] wired to `settings` (using
/// least-authority `MonotonicReadOnly` when `settings.max_retry_attempts() == 0` and
/// `MonotonicReadAndWait` when `settings.max_retry_attempts() >= 1`).
#[must_use]
pub fn build_seeder_map_contract_fixture_bundle(
    settings: SeederMapDiscoverySettings,
) -> SeederMapDiscoveryContractFixtureBundle {
    let initial_state =
        build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            ..ChainSubstituteInitialStateOverrides::default()
        });
    let chain_substitute = Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
        initial_state: Some(initial_state),
        ..ChainPortSubstituteOverrides::default()
    }));
    let chain_decl = chain_port::declaration::build_chain_member_declaration(
        chain_port::declaration::ChainMemberDeclarationOverrides {
            identifier: Some(ChainIdentifier::Base),
            ..chain_port::declaration::ChainMemberDeclarationOverrides::default()
        },
    );
    let chain_id_num = chain_decl
        .service_capabilities()
        .caip2_chain_id()
        .chain_id();
    let head_reference = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(chain_id_num),
        block_height: Some(1_024_u64),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(1_700_000_000_u64),
        ..SettlementReferenceOverrides::default()
    });
    let hard_reference = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(chain_id_num),
        block_height: Some(1_014_u64),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        block_timestamp_unix_seconds: Some(1_699_999_880_u64),
        ..SettlementReferenceOverrides::default()
    });
    let settled_reference = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(chain_id_num),
        block_height: Some(1_004_u64),
        settlement_tier: Some(SettlementTierIdentifier::Settled),
        block_timestamp_unix_seconds: Some(1_699_999_760_u64),
        ..SettlementReferenceOverrides::default()
    });
    let tier_references = vec![head_reference, hard_reference, settled_reference];
    let fixture_chain_port = Arc::new(FixtureChainPort::new(Arc::clone(&chain_substitute)));
    let chain_port_concrete = Arc::clone(&fixture_chain_port);
    let chain_port_arc: Arc<dyn IChainPort> = chain_port_concrete;
    let registered = build_chain_registered_endpoint(
        chain_port_arc,
        ChainRegisteredEndpointConstructorParamsOverrides {
            endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                ChainEndpointOrdinalConstructorParamsOverrides::default(),
            )),
            declaration: Some(chain_decl),
        },
    );
    let chain_deps: ChainCallDeps =
        build_chain_call_deps(vec![registered], ChainCallDepsConstructorParamsOverrides);

    let (clock_scope, clock_forms) = if settings.max_retry_attempts() == 0 {
        (
            ClockAuthorityScope::MonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
        )
    } else {
        let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: settings.retry_initial_backoff_millis(),
            max_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_attempts: u32::from(settings.max_retry_attempts()),
        })
        .expect("admitted settings produce valid RetryBackoffBounds");
        (
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([
                ClockRequestForm::MonotonicSample,
                ClockRequestForm::RetryBackoffWait(bounds),
            ]),
        )
    };
    let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(clock_scope),
        accepted_request_forms: Some(clock_forms),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let clock_substitute =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(clock_decl.clone()),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let clock_deps: CallClockDeps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(clock_substitute.clone()),
                WiredClockMemberOverrides {
                    declaration: Some(clock_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );

    let overlay_stub =
        StubSeederMapOverlayResolver::with_default_endpoints(vec![build_default_overlay_endpoint(
            0x42_u8,
        )]);
    let deployment_locators_input_forms: ReadDeploymentAndLocatorsInputForms =
        build_read_deployment_and_locators_input_forms(
            ReadDeploymentAndLocatorsInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                ciphertext_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                sidecar_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
            },
        );
    let current_reference_plan_params =
        build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
            operation: Some(ChainOperation::CurrentSettlementReference),
            expected_chain: Some(ChainIdentifier::Base),
            minimum_settlement_tier: Some(settings.minimum_settlement_tier()),
            is_priced_deployment: Some(false),
            expected_hash_card_form: Some(None),
            ..ChainStagePlanParamsOverrides::default()
        });
    let deployment_locators_plan_params =
        build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
            operation: Some(ChainOperation::ReadDeploymentAndLocators),
            expected_chain: Some(ChainIdentifier::Base),
            minimum_settlement_tier: Some(settings.minimum_settlement_tier()),
            is_priced_deployment: Some(false),
            expected_hash_card_form: Some(None),
            ..ChainStagePlanParamsOverrides::default()
        });

    let adapter = Arc::new(build_seeder_map_discovery_adapter(
        chain_deps,
        clock_deps,
        Box::new(overlay_stub.clone()),
        SeederMapDiscoveryAdapterConstructorParamsOverrides {
            settings: Some(settings),
            chain_identifier: Some(ChainIdentifier::Base),
            current_reference_plan_params: Some(current_reference_plan_params),
            deployment_locators_plan_params: Some(deployment_locators_plan_params),
            deployment_locators_input_forms: Some(deployment_locators_input_forms),
            ..SeederMapDiscoveryAdapterConstructorParamsOverrides::default()
        },
    ));
    let fixture = Arc::new(SeederMapDiscoveryContractFixture {
        chain_substitute: Arc::clone(&chain_substitute),
        chain_port: fixture_chain_port,
        tier_references,
        announced_root: Arc::new(Mutex::new(None)),
        overlay_stub: overlay_stub.clone(),
    });
    let port_check_concrete = Arc::clone(&adapter);
    let _port_check: Arc<dyn IDiscoveryPort> = port_check_concrete;
    let _endpoint_type_check: Option<CandidatePeerEndpoint> = None;
    let _upsert_type_check: Option<UpsertLedgerRecordsPayload> = None;
    let _disp_type_check: Option<DiscoveryDisposition> = None;
    let _err_type_check: Option<DiscoveryError> = None;
    SeederMapDiscoveryContractFixtureBundle {
        adapter,
        fixture,
        chain_substitute,
        clock_substitute,
        overlay_stub,
        head_reference,
    }
}
