//! Reference compliant and fault-injecting `IDiscoveryPort` and `IDiscoveryContractFixture` test doubles for [`super`] contract-runner tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy,
    CandidatePeerProduct, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DecodeCandidatePeerParams, DecodeSwarmLocatorParams,
    Ipv4PeerEndpointOverrides, OverlayRelayPeerEndpointOverrides, PeerIpReachability,
    SwarmCodecKind, arb_malformed_candidate_peer_product_for_form, build_candidate_peer_product,
    build_candidate_peer_view, build_ipv4_peer_endpoint, build_overlay_relay_peer_endpoint,
};

use crate::acceptance::DiscoveryCompositionRefusal;
use crate::declaration::{
    ComputeMemberOutputFormParams, DiscoveryAdmittedPeerPolicy, DiscoveryDeclaration,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQueryForm, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchOverrides, DiscoveryMemberOutputForm,
    EmptyDiscoveryMemberCandidateBatchParams, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    build_discovery_member_candidate_batch,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams, NonEmptyDiscoverySourceFailuresOverrides,
    build_exhausted_discovery_error,
};
use crate::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};

use super::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractError,
    DiscoveryConsumerContractErrorOverrides, DiscoveryConsumerRegressionCase,
    DiscoveryConsumerRegressionSubject, DiscoveryContractSeedQuery, DiscoveryProducerContractCheck,
    DiscoveryProducerContractError, DiscoveryProducerContractErrorOverrides,
    DiscoveryProducerRegressionCase, IDiscoveryContractFixture, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload, SeedDiscoveryContractQueryReturn,
    SeedDiscoveryContractQuerySuccessReturn, build_discovery_consumer_contract_error,
    build_discovery_producer_contract_error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReferenceContractFault {
    None,
    AlwaysPortFailure,
    SpoofedBatchOutputSource,
    MalformedCandidateEncoding,
    WrongCandidateObjectRoot,
    BogonCandidateUnderObservedUnfiltered,
    AcceptUnacceptedDescriptors,
    AcceptUnselectedAndResumeAndScope,
    RejectAtMaxMultiHomedLocators,
    AcceptMalformedLocators,
    AcceptDivergentMultiHomedRoots,
}

fn dht_port_error(disposition: DiscoveryDisposition) -> DiscoveryError {
    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition,
        member: Some(DiscoveryIdentifier::Dht),
        detail: DiscoveryRefusalDetail::UnselectedIdentifier {
            identifier: DiscoveryIdentifier::Dht,
        },
    })
}

impl ReferenceContractFault {
    pub(super) fn expected_producer_diagnostic(self) -> String {
        match self {
            Self::None => {
                DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms.to_string()
            }
            Self::AlwaysPortFailure => {
                dht_port_error(DiscoveryDisposition::PreEffectFailure).to_string()
            }
            Self::SpoofedBatchOutputSource => {
                let refusal = DiscoveryCompositionRefusal::UnexpectedBatchSourceMember {
                    received_member: DiscoveryIdentifier::Local,
                };
                refusal.to_string()
            }
            Self::MalformedCandidateEncoding => {
                let accepted_form = CandidatePeerForm::ObservedUnfiltered {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                };
                let mut det_runner = TestRunner::deterministic();
                let malformed = arb_malformed_candidate_peer_product_for_form(accepted_form)
                    .new_tree(&mut det_runner)
                    .expect("malformed candidate peer sample generated")
                    .current();
                malformed
                    .decode_receipt(DecodeCandidatePeerParams { accepted_form })
                    .expect_err("malformed candidate fails decode_receipt")
                    .to_string()
            }
            Self::WrongCandidateObjectRoot => String::from(
                "decoded candidate source dht or object root disagreed with member dht",
            ),
            Self::BogonCandidateUnderObservedUnfiltered => {
                let bogon_err =
                    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(DiscoveryIdentifier::Dht),
                        detail: DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                            source: DiscoveryIdentifier::Dht,
                            required_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
                            endpoint_kind: CandidatePeerEndpointKind::Ipv4,
                            ip_reachability: Some(PeerIpReachability::Bogon),
                        },
                    });
                build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides {
                    failures: Some(BTreeMap::from([(DiscoveryIdentifier::Dht, bogon_err)])),
                })
                .to_string()
            }
            Self::AcceptUnacceptedDescriptors
            | Self::AcceptUnselectedAndResumeAndScope
            | Self::RejectAtMaxMultiHomedLocators
            | Self::AcceptMalformedLocators
            | Self::AcceptDivergentMultiHomedRoots => String::new(),
        }
    }

    pub(super) fn expected_consumer_diagnostic(self) -> String {
        match self {
            Self::AlwaysPortFailure => {
                dht_port_error(DiscoveryDisposition::PreEffectFailure).to_string()
            }
            Self::AcceptUnacceptedDescriptors => String::from(
                "unaccepted_query_form: IDiscoveryPort::invoke did not return ValueRefusal",
            ),
            Self::AcceptUnselectedAndResumeAndScope => {
                String::from("port invoke did not refuse unselected stage plan for local")
            }
            Self::RejectAtMaxMultiHomedLocators => {
                let bound_err = dht_port_error(DiscoveryDisposition::ValueRefusal);
                let prefix = "max_locators_and_max_ceilings: port invoke failed at declared bound";
                format!("{prefix}: {bound_err}")
            }
            Self::AcceptMalformedLocators => String::from(
                "malformed_locator: IDiscoveryPort::invoke did not return ValueRefusal",
            ),
            Self::AcceptDivergentMultiHomedRoots => String::from(
                "divergent_multi_homed_root: IDiscoveryPort::invoke did not return ValueRefusal",
            ),
            Self::None
            | Self::SpoofedBatchOutputSource
            | Self::MalformedCandidateEncoding
            | Self::WrongCandidateObjectRoot
            | Self::BogonCandidateUnderObservedUnfiltered => String::new(),
        }
    }

    pub(super) fn expected_producer_error(
        self,
        failed_check: DiscoveryProducerContractCheck,
        member: DiscoveryIdentifier,
        expected_form: DiscoveryLocatorQueryForm,
        regression_case: Option<&DiscoveryProducerRegressionCase>,
    ) -> DiscoveryProducerContractError {
        let reg = regression_case.expect("producer regression case recorded");
        assert_eq!(reg.query_form, expected_form);
        assert_eq!(reg.output_codec_kind, SwarmCodecKind::FieldFrame);
        assert_eq!(
            reg.admitted_peer_policy,
            DiscoveryAdmittedPeerPolicy::LocalNetwork
        );
        assert_eq!(reg.query.query_form(), expected_form);
        assert_eq!(reg.query.locators().len(), 1);
        let accepted_form = expected_form.swarm_locator_form();
        let params = DecodeSwarmLocatorParams { accepted_form };
        assert!(reg.query.locators()[0].decode_receipt(params).is_ok());
        build_discovery_producer_contract_error(DiscoveryProducerContractErrorOverrides {
            failed_check: Some(failed_check),
            member: Some(member),
            regression_case: Some(Some(reg.clone())),
            diagnostic: Some(self.expected_producer_diagnostic()),
        })
    }

    pub(super) fn expected_consumer_error(
        self,
        failed_check: DiscoveryConsumerContractCheck,
        expected_form: DiscoveryLocatorQueryForm,
        regression_case: Option<&DiscoveryConsumerRegressionCase>,
    ) -> DiscoveryConsumerContractError {
        let expected_kind = match self {
            Self::AlwaysPortFailure => Some("accepted"),
            Self::AcceptMalformedLocators => Some("malformed"),
            Self::AcceptDivergentMultiHomedRoots => Some("divergent"),
            Self::None
            | Self::SpoofedBatchOutputSource
            | Self::MalformedCandidateEncoding
            | Self::WrongCandidateObjectRoot
            | Self::BogonCandidateUnderObservedUnfiltered
            | Self::AcceptUnacceptedDescriptors
            | Self::AcceptUnselectedAndResumeAndScope
            | Self::RejectAtMaxMultiHomedLocators => None,
        };
        let verified_regression = match expected_kind {
            None => {
                assert_eq!(regression_case, None);
                None
            }
            Some(expected) => {
                let case = regression_case.expect("shrunk consumer regression case recorded");
                let accepted_form = expected_form.swarm_locator_form();
                let params = DecodeSwarmLocatorParams { accepted_form };
                let actual = match &case.subject {
                    DiscoveryConsumerRegressionSubject::AcceptedQuery {
                        query_form,
                        output_codec_kind,
                        query,
                    } => {
                        assert_eq!(*query_form, expected_form);
                        assert_eq!(*output_codec_kind, SwarmCodecKind::FieldFrame);
                        assert_eq!(query.query_form(), expected_form);
                        assert_eq!(query.locators().len(), 1);
                        assert!(query.locators()[0].decode_receipt(params).is_ok());
                        "accepted"
                    }
                    DiscoveryConsumerRegressionSubject::MalformedLocator {
                        query_form,
                        output_codec_kind,
                        malformed_locator,
                    } => {
                        assert_eq!(*query_form, expected_form);
                        assert_eq!(*output_codec_kind, SwarmCodecKind::FieldFrame);
                        assert_eq!(malformed_locator.form(), accepted_form);
                        assert!(malformed_locator.decode_receipt(params).is_err());
                        "malformed"
                    }
                    DiscoveryConsumerRegressionSubject::DivergentRootTuple {
                        query_form,
                        output_codec_kind,
                        primary_locator,
                        conflicting_locator,
                    } => {
                        assert_eq!(*query_form, expected_form);
                        assert_eq!(*output_codec_kind, SwarmCodecKind::FieldFrame);
                        let primary = primary_locator
                            .decode_receipt(params)
                            .expect("shrunk primary locator decodes");
                        let other_params = DecodeSwarmLocatorParams { accepted_form };
                        let conflicting = conflicting_locator
                            .decode_receipt(other_params)
                            .expect("shrunk conflicting locator decodes");
                        assert_ne!(
                            primary.view.target.object_root(),
                            conflicting.view.target.object_root()
                        );
                        "divergent"
                    }
                };
                assert_eq!(actual, expected);
                Some(case.clone())
            }
        };
        build_discovery_consumer_contract_error(DiscoveryConsumerContractErrorOverrides {
            failed_check: Some(failed_check),
            member: Some(DiscoveryIdentifier::Dht),
            regression_case: Some(verified_regression),
            diagnostic: Some(self.expected_consumer_diagnostic()),
        })
    }
}

pub(super) struct RecordingContractFixture {
    seeded_queries: Mutex<Vec<Option<DiscoveryContractSeedQuery>>>,
    fail_seeding: bool,
}

impl RecordingContractFixture {
    pub(super) fn new(fail_seeding: bool) -> Self {
        Self {
            seeded_queries: Mutex::new(Vec::new()),
            fail_seeding,
        }
    }

    pub(super) fn recorded_count(&self) -> usize {
        self.seeded_queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub(super) fn saw_some_and_none(&self) -> bool {
        let guard = self
            .seeded_queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let saw_some = guard.iter().any(Option::is_some);
        let saw_none = guard.iter().any(Option::is_none);
        saw_some && saw_none
    }
}

impl IDiscoveryContractFixture for RecordingContractFixture {
    fn seed_query(
        &self,
        params: SeedDiscoveryContractQueryParams,
        payload: SeedDiscoveryContractQueryPayload,
    ) -> SeedDiscoveryContractQueryReturn {
        if self.fail_seeding {
            return Err(DiscoveryError::from_refusal_detail(
                DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::PreEffectFailure,
                    member: Some(params.declaration.identifier()),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                        identifier: params.declaration.identifier(),
                    },
                },
            ));
        }
        let seeded = payload.seed_query.is_some();
        self.seeded_queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(payload.seed_query);
        Ok(SeedDiscoveryContractQuerySuccessReturn { seeded })
    }
}

pub(super) struct ReferenceCompliantDiscoveryPort {
    declaration: DiscoveryDeclaration,
    fault: ReferenceContractFault,
}

fn ready_member_refusal<'a>(
    disposition: DiscoveryDisposition,
    member: DiscoveryIdentifier,
    detail: DiscoveryRefusalDetail,
) -> DiscoveryPortCallFuture<'a> {
    Box::pin(std::future::ready(Err(
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition,
            member: Some(member),
            detail,
        }),
    )))
}

fn ready_input_form_refusal<'a>(
    member: DiscoveryIdentifier,
    received_form: DiscoveryLocatorQueryForm,
) -> DiscoveryPortCallFuture<'a> {
    ready_member_refusal(
        DiscoveryDisposition::ValueRefusal,
        member,
        DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot: DiscoveryInputSlot::LocatorQuery,
                received_form,
            },
        },
    )
}

impl ReferenceCompliantDiscoveryPort {
    pub(super) fn new(declaration: DiscoveryDeclaration, fault: ReferenceContractFault) -> Self {
        Self { declaration, fault }
    }
}

impl IDiscoveryPort for ReferenceCompliantDiscoveryPort {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let member = self.declaration.identifier();
        let fault = self.fault;
        if fault == ReferenceContractFault::AlwaysPortFailure {
            let detail = DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member };
            return ready_member_refusal(DiscoveryDisposition::PreEffectFailure, member, detail);
        }

        if fault != ReferenceContractFault::AcceptUnselectedAndResumeAndScope {
            if !params.plan_params.includes_source(member) {
                let detail = DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member };
                return ready_member_refusal(DiscoveryDisposition::ValueRefusal, member, detail);
            }
            match payload.idempotency_key.scope_kind() {
                IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall => {}
                IdempotencyScopeKind::SagaRun
                | IdempotencyScopeKind::SagaCompensation
                | IdempotencyScopeKind::SagaFinalizer => {
                    if let DiscoveryInvocationEnvelope::Fresh(ref q) = payload.envelope {
                        return ready_input_form_refusal(member, q.query_form());
                    }
                }
            }
        }

        let query = match payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => {
                if fault == ReferenceContractFault::AcceptUnselectedAndResumeAndScope {
                    let fallback_form = *self
                        .declaration
                        .accepted_query_forms()
                        .iter()
                        .next()
                        .expect("declaration has non-empty accepted_query_forms");
                    let out_form = DiscoveryMemberOutputForm::from_member_policy(
                        member,
                        self.declaration.emission_policy(),
                        fallback_form.scheme_id(),
                        params.plan_params.output_codec_kind(),
                    );
                    return Box::pin(std::future::ready(Ok(
                        DiscoveryMemberCandidateBatch::empty(
                            EmptyDiscoveryMemberCandidateBatchParams {
                                output_form: out_form,
                            },
                        ),
                    )));
                }
                let detail = DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key: payload.idempotency_key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                };
                return ready_member_refusal(DiscoveryDisposition::ValueRefusal, member, detail);
            }
            DiscoveryInvocationEnvelope::Fresh(q) => q,
        };

        let query_form = query.query_form();
        if fault == ReferenceContractFault::RejectAtMaxMultiHomedLocators
            && query.locators().len() == MAX_DISCOVERY_LOCATORS_PER_QUERY
        {
            let detail = DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member };
            return ready_member_refusal(DiscoveryDisposition::ValueRefusal, member, detail);
        }
        let output_codec = params.plan_params.output_codec_kind();
        let output_form =
            match self
                .declaration
                .compute_member_output_form(ComputeMemberOutputFormParams {
                    query_form,
                    output_codec_kind: output_codec,
                }) {
                Some(computed) => computed,
                None => {
                    if fault == ReferenceContractFault::AcceptUnacceptedDescriptors {
                        DiscoveryMemberOutputForm::from_member_policy(
                            member,
                            self.declaration.emission_policy(),
                            query_form.scheme_id(),
                            output_codec,
                        )
                    } else {
                        return ready_input_form_refusal(member, query_form);
                    }
                }
            };

        let mut expected_root = None;
        for locator in query.locators() {
            match locator.decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: locator.form(),
            }) {
                Ok(decoded) => {
                    let root = *decoded.view.target.object_root();
                    match expected_root {
                        None => expected_root = Some(root),
                        Some(first_root) if first_root != root => {
                            if fault != ReferenceContractFault::AcceptDivergentMultiHomedRoots {
                                let detail = DiscoveryRefusalDetail::QueryObjectRootMismatch {
                                    expected_root: first_root,
                                    actual_root: root,
                                };
                                return ready_member_refusal(
                                    DiscoveryDisposition::ValueRefusal,
                                    member,
                                    detail,
                                );
                            }
                        }
                        Some(_) => {}
                    }
                }
                Err(locator_err) => {
                    if fault == ReferenceContractFault::AcceptMalformedLocators {
                        expected_root =
                            Some(build_merkle_root(MerkleRootConstructorParamsOverrides {
                                scheme_id: Some(query_form.scheme_id()),
                                bytes: None,
                            }));
                    } else {
                        let detail = DiscoveryRefusalDetail::SwarmLocators(locator_err);
                        return ready_member_refusal(
                            DiscoveryDisposition::ValueRefusal,
                            member,
                            detail,
                        );
                    }
                }
            }
        }

        let target_root = expected_root.expect("validated query contains at least one locator");
        let batch_output_form = if fault == ReferenceContractFault::SpoofedBatchOutputSource {
            let other = if member == DiscoveryIdentifier::Local {
                DiscoveryIdentifier::Dht
            } else {
                DiscoveryIdentifier::Local
            };
            DiscoveryMemberOutputForm::from_member_policy(
                other,
                self.declaration.emission_policy(),
                query_form.scheme_id(),
                output_codec,
            )
        } else {
            output_form
        };

        let candidate_source = batch_output_form.source_id();
        let candidate_root = if fault == ReferenceContractFault::WrongCandidateObjectRoot {
            let mut flipped = [0x9A_u8; MERKLE_ROOT_BYTE_LENGTH];
            if query_form.scheme_id() == CommitmentSchemeId::Blake3Bao1k {
                flipped[32..].fill(0_u8);
            }
            if flipped == *target_root.as_bytes() {
                flipped[0] ^= 0x01_u8;
            }
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(query_form.scheme_id()),
                bytes: Some(flipped),
            })
        } else {
            target_root
        };

        let endpoint = if fault == ReferenceContractFault::BogonCandidateUnderObservedUnfiltered {
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([0, 0, 0, 1]),
                port: Some(6_881),
            }))
        } else if member == DiscoveryIdentifier::SeederMap {
            CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
                OverlayRelayPeerEndpointOverrides::default(),
            ))
        } else {
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([1, 1, 1, 1]),
                port: Some(6_881),
            }))
        };

        let candidate: CandidatePeerProduct = if fault
            == ReferenceContractFault::MalformedCandidateEncoding
        {
            let mut det_runner = TestRunner::deterministic();
            arb_malformed_candidate_peer_product_for_form(batch_output_form.candidate_peer_form())
                .new_tree(&mut det_runner)
                .expect("malformed candidate peer sample generated")
                .current()
        } else {
            build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                form: Some(batch_output_form.candidate_peer_form()),
                view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                    source_id: Some(candidate_source),
                    object_root: Some(candidate_root),
                    endpoint: Some(endpoint),
                })),
            })
        };

        Box::pin(std::future::ready(Ok(
            build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
                output_form: Some(batch_output_form),
                candidates: Some(vec![candidate]),
            }),
        )))
    }
}
