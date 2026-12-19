//! `<DiscoveryPortSubstitute as IDiscoveryContractFixture>` and `<DiscoveryPortSubstitute as IDiscoveryPortContractHarness>` implementations for [`super`].

use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpoint, Ipv6PeerEndpoint, OVERLAY_ENDPOINT_ID_BYTES,
    OverlayRelayPeerEndpoint, SwarmLocatorProduct, SwarmLocatorScope,
};

use crate::call::{
    IDiscoveryContractFixture, SeedDiscoveryContractQueryParams, SeedDiscoveryContractQueryPayload,
    SeedDiscoveryContractQueryReturn, SeedDiscoveryContractQuerySuccessReturn,
};
use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};

use super::interface::{
    DiscoveryPortSubstitute, DiscoveryPortSubstituteError, DiscoverySubstituteMemberError,
    DiscoverySubstituteObjectEntry, DiscoverySubstituteObjectEntryConstructorParams,
    DiscoverySubstituteServiceState, EmptyDiscoverySubstituteObjectEntryParams,
};
use super::interface_harness::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryPortContractScenario, IDiscoveryPortContractHarness,
};
use super::values::upsert_object_entry_locked;

fn map_substitute_entry_error(
    member: DiscoveryIdentifier,
    err: DiscoveryPortSubstituteError,
) -> DiscoveryError {
    match err {
        DiscoveryPortSubstituteError::RootOnlyChainDeploymentLocator { offending_form } => {
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(member),
                detail: DiscoveryRefusalDetail::Declaration(
                    DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                        offending_form,
                    },
                ),
            })
        }
        DiscoveryPortSubstituteError::StateLockPoisoned { member: m } => {
            DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
                disposition: DiscoveryDisposition::PreEffectFailure,
                member: m,
                source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned { member: m }),
            })
        }
        DiscoveryPortSubstituteError::UnknownIdentifierName { .. }
        | DiscoveryPortSubstituteError::UnknownWireCode { .. }
        | DiscoveryPortSubstituteError::EmptyEndpointBatch
        | DiscoveryPortSubstituteError::TooManyEndpointsInBatch { .. }
        | DiscoveryPortSubstituteError::TooManyChainDeploymentLocators { .. }
        | DiscoveryPortSubstituteError::TooManyTrackedObjects { .. }
        | DiscoveryPortSubstituteError::TooManyScriptedSteps { .. } => {
            DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member,
                source: Box::new(err),
            })
        }
    }
}

fn default_seeded_endpoints_for_declaration(
    expectation: &DiscoveryInnerServiceExpectation,
) -> Vec<CandidatePeerEndpoint> {
    match expectation {
        DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => vec![
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0x6E_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: String::from("iroh://seeder-a.chaintorrent.example:4433"),
            }),
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0x7E_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: String::from("iroh://seeder-b.chaintorrent.example:4433"),
            }),
        ],
        DiscoveryInnerServiceExpectation::None => vec![
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [1, 1, 1, 1],
                port: 6_881,
            }),
            CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets: [
                    0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x88, 0x88,
                ],
                port: 6_881,
            }),
        ],
    }
}

impl IDiscoveryContractFixture for DiscoveryPortSubstitute {
    fn seed_query(
        &self,
        params: SeedDiscoveryContractQueryParams,
        payload: SeedDiscoveryContractQueryPayload,
    ) -> SeedDiscoveryContractQueryReturn {
        let member = self.identifier();
        let Some(seed_query) = payload.seed_query else {
            let Ok(mut guard) = self.state.lock() else {
                return Err(DiscoveryError::from_member_source(
                    DiscoveryMemberSourceErrorParams {
                        disposition: DiscoveryDisposition::PreEffectFailure,
                        member,
                        source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                            member,
                        }),
                    },
                ));
            };
            guard.active_state = DiscoverySubstituteServiceState::Available;
            guard.scripted_steps.clear();
            return Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: false });
        };

        let expectation = params.declaration.inner_service_expectation();
        let endpoints = default_seeded_endpoints_for_declaration(expectation);
        let chain_deployment_locators: Vec<SwarmLocatorProduct> = match expectation {
            DiscoveryInnerServiceExpectation::SeederMapChainLocators(seeder_expectation) => {
                seed_query
                    .query
                    .locators()
                    .iter()
                    .filter(|loc| {
                        loc.form().scope() == SwarmLocatorScope::RootOnly
                            || seeder_expectation
                                .expected_chain_locator_forms()
                                .contains(&loc.form())
                    })
                    .cloned()
                    .collect()
            }
            DiscoveryInnerServiceExpectation::None => Vec::new(),
        };
        let entry = DiscoverySubstituteObjectEntry::try_new(
            DiscoverySubstituteObjectEntryConstructorParams {
                endpoints,
                chain_deployment_locators,
            },
        )
        .map_err(|err| map_substitute_entry_error(member, err))?;

        let Ok(mut guard) = self.state.lock() else {
            return Err(DiscoveryError::from_member_source(
                DiscoveryMemberSourceErrorParams {
                    disposition: DiscoveryDisposition::PreEffectFailure,
                    member,
                    source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned { member }),
                },
            ));
        };
        guard.active_state = DiscoverySubstituteServiceState::Available;
        guard.scripted_steps.clear();
        upsert_object_entry_locked(&mut guard, seed_query.expected_object_root, entry);
        Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: true })
    }
}

impl IDiscoveryPortContractHarness for DiscoveryPortSubstitute {
    fn apply_scenario(
        &self,
        params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn {
        let member = self.identifier();
        match payload.scenario {
            DiscoveryPortContractScenario::ResetAvailable => {
                let Ok(mut guard) = self.state.lock() else {
                    return Err(DiscoveryError::from_member_source(
                        DiscoveryMemberSourceErrorParams {
                            disposition: DiscoveryDisposition::PreEffectFailure,
                            member,
                            source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                                member,
                            }),
                        },
                    ));
                };
                guard.active_state = DiscoverySubstituteServiceState::Available;
                guard.tracked_objects.clear();
                guard.tracked_object_order.clear();
                guard.scripted_steps.clear();
                Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
            }
            DiscoveryPortContractScenario::EmptySwarm { object_root } => {
                let Ok(mut guard) = self.state.lock() else {
                    return Err(DiscoveryError::from_member_source(
                        DiscoveryMemberSourceErrorParams {
                            disposition: DiscoveryDisposition::PreEffectFailure,
                            member,
                            source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                                member,
                            }),
                        },
                    ));
                };
                guard.active_state = DiscoverySubstituteServiceState::Available;
                guard.scripted_steps.clear();
                upsert_object_entry_locked(
                    &mut guard,
                    object_root,
                    DiscoverySubstituteObjectEntry::empty(
                        EmptyDiscoverySubstituteObjectEntryParams,
                    ),
                );
                Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
            }
            DiscoveryPortContractScenario::AnnouncedSwarm {
                object_root,
                endpoints,
            } => {
                let chain_deployment_locators: Vec<SwarmLocatorProduct> =
                    match params.declaration.inner_service_expectation() {
                        DiscoveryInnerServiceExpectation::SeederMapChainLocators(
                            seeder_expectation,
                        ) => match payload.seed_query.as_ref() {
                            Some(seed_query) => seed_query
                                .query
                                .locators()
                                .iter()
                                .filter(|loc| {
                                    loc.form().scope() == SwarmLocatorScope::RootOnly
                                        || seeder_expectation
                                            .expected_chain_locator_forms()
                                            .contains(&loc.form())
                                })
                                .cloned()
                                .collect(),
                            None => Vec::new(),
                        },
                        DiscoveryInnerServiceExpectation::None => Vec::new(),
                    };
                let entry = DiscoverySubstituteObjectEntry::try_new(
                    DiscoverySubstituteObjectEntryConstructorParams {
                        endpoints: endpoints.endpoints().to_vec(),
                        chain_deployment_locators,
                    },
                )
                .map_err(|err| map_substitute_entry_error(member, err))?;
                let Ok(mut guard) = self.state.lock() else {
                    return Err(DiscoveryError::from_member_source(
                        DiscoveryMemberSourceErrorParams {
                            disposition: DiscoveryDisposition::PreEffectFailure,
                            member,
                            source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                                member,
                            }),
                        },
                    ));
                };
                guard.active_state = DiscoverySubstituteServiceState::Available;
                guard.scripted_steps.clear();
                upsert_object_entry_locked(&mut guard, object_root, entry);
                Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
            }
            DiscoveryPortContractScenario::OuterEdgeFault(fault) => {
                let Ok(mut guard) = self.state.lock() else {
                    return Err(DiscoveryError::from_member_source(
                        DiscoveryMemberSourceErrorParams {
                            disposition: DiscoveryDisposition::PreEffectFailure,
                            member,
                            source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                                member,
                            }),
                        },
                    ));
                };
                guard.active_state = DiscoverySubstituteServiceState::OuterEdgeFault(fault);
                guard.scripted_steps.clear();
                Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
            }
        }
    }
}
