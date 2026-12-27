//! Deterministic remote port stubs (`QuorumView`, `Discovery`, `Transport`, `SeedHost`, `Custody`) for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::sync::Arc;

use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams,
};
use chain_port::declaration::{ChainMemberDeclarationOverrides, build_chain_member_declaration};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port_substitute::{ChainPortSubstituteOverrides, build_chain_port_substitute};
use chain_port::quorum_view::{
    ReadQuorumViewDeps, ReadQuorumViewDepsOverrides, build_read_quorum_view_deps,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    FreshnessWindowBounds, FreshnessWindowBoundsParams, RetryBackoffBoundsOverrides,
    build_clock_declaration, build_retry_backoff_bounds,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use custody_port::call::{
    CustodyCallDeps, CustodyCallDepsOverrides, CustodyCallMemberOverrides, build_custody_call_deps,
    build_custody_call_member,
};
use custody_port::declaration::{
    CustodyBlobHeaderOverrides, CustodyDerivationBranch, CustodyIdentifier, CustodyRecordKind,
    DeviceRole, RecipientEnvelopeAlgebra, build_custody_blob_header,
};
use custody_port::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, PreCustodyDisposition,
    PreCustodyRefusalDetail,
};
use custody_port::port::{
    CustodiedMaterialView, CustodyCallFuture, CustodyFamilyOutput, CustodyPortParams,
    CustodyPortPayload, ICustodyPort, ReadCustodiedMaterialResponse,
    ReadCustodiedMaterialResponseOverrides, build_read_custodied_material_response,
};
use discovery_port::call::{
    DiscoveryCallDeps, DiscoveryCallDepsOverrides, build_discovery_call_deps,
};
use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryInvocationPayload, DiscoveryMemberCandidateBatch,
    DiscoveryMemberOutputForm, EmptyDiscoveryMemberCandidateBatchParams,
};
use discovery_port::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_envelope_secret_key_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root_product,
};
use seed_host_port::call::{
    SeedHostCallDeps, SeedHostCallDepsOverrides, build_seed_host_call_deps,
};
use seed_host_port::declaration::{
    SeedHostHoldingRecordOverrides, SeedHostIdentifier, SeedHostOperationKind, SeedHostOutput,
    SeedHostOutputOverrides, SeedHostOutputPayload, build_seed_host_holding_record,
    build_seed_host_output,
};
use seed_host_port::port::{
    ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
};
use transport_port::call::{
    TransportCallDeps, TransportCallDepsOverrides, build_transport_call_deps,
};
use transport_port::declaration::{
    TransportFamilyOutput, TransportFamilyOutputOverrides, TransportIdentifier,
    TransportTransferEnvelope, VerifiedPieceAcquisitionOutputOverrides,
    build_transport_family_output, build_verified_piece_acquisition_output,
};
use transport_port::port::{
    ITransportPort, TransportPortCallFuture, TransportPortParams, TransportPortPayload,
};

pub(super) fn make_quorum_view_deps(healthy: bool) -> Result<ReadQuorumViewDeps, String> {
    let endpoint_count = if healthy { 3_u8 } else { 1_u8 };
    let mut endpoints = Vec::new();
    for idx in 0_u8..endpoint_count {
        let ordinal =
            ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams { ordinal: idx })
                .map_err(|err| format!("ordinal: {err}"))?;
        let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            ..ChainPortSubstituteOverrides::default()
        });
        let endpoint = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
            endpoint_ordinal: ordinal,
            declaration: build_chain_member_declaration(ChainMemberDeclarationOverrides::default()),
            port: Arc::new(sub),
        })
        .map_err(|err| format!("endpoint: {err}"))?;
        endpoints.push(endpoint);
    }
    let chain_deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams { endpoints })
        .map_err(|err| format!("chain deps: {err}"))?;
    let freshness_30s = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
        declared_window_millis: 30_000_u64,
        stricter_local_cap_millis: None,
    })
    .map_err(|err| format!("freshness: {err}"))?;
    let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(freshness_30s),
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let clock_member = build_wired_clock_member(
        Box::new(clock_sub),
        WiredClockMemberOverrides {
            declaration: Some(clock_decl),
        },
    );
    let clock_deps = build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, clock_member)]),
        CallClockDepsOverrides::default(),
    );
    Ok(build_read_quorum_view_deps(
        chain_deps,
        clock_deps,
        ReadQuorumViewDepsOverrides::default(),
    ))
}

struct StubDiscoveryPort {
    source: DiscoveryIdentifier,
}

impl IDiscoveryPort for StubDiscoveryPort {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        _payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let output_form = DiscoveryMemberOutputForm::from_member_policy(
            self.source,
            params
                .plan_params
                .admitted_peer_policy()
                .to_candidate_peer_policy(),
            CommitmentSchemeId::CtMerkle512_4kV1,
            params.plan_params.output_codec_kind(),
        );
        let batch =
            DiscoveryMemberCandidateBatch::empty(EmptyDiscoveryMemberCandidateBatchParams {
                output_form,
            });
        Box::pin(ready(Ok(batch)))
    }
}

pub(super) fn make_discovery_deps() -> DiscoveryCallDeps {
    let dht: Arc<dyn IDiscoveryPort> = Arc::new(StubDiscoveryPort {
        source: DiscoveryIdentifier::Dht,
    });
    let tracker: Arc<dyn IDiscoveryPort> = Arc::new(StubDiscoveryPort {
        source: DiscoveryIdentifier::Tracker,
    });
    let seeder_map: Arc<dyn IDiscoveryPort> = Arc::new(StubDiscoveryPort {
        source: DiscoveryIdentifier::SeederMap,
    });
    build_discovery_call_deps(
        BTreeMap::from([
            (DiscoveryIdentifier::Dht, dht),
            (DiscoveryIdentifier::Tracker, tracker),
            (DiscoveryIdentifier::SeederMap, seeder_map),
        ]),
        DiscoveryCallDepsOverrides,
    )
}

#[derive(Clone, Copy)]
pub(super) enum TransportStubBehavior {
    PiecesReady,
}

struct StubTransportPort {
    behavior: TransportStubBehavior,
}

impl ITransportPort for StubTransportPort {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
        match self.behavior {
            TransportStubBehavior::PiecesReady => {
                let out = match payload.envelope {
                    TransportTransferEnvelope::AcquireVerifiedPieces(acquire) => {
                        let target = acquire.target().clone();
                        let active_locator = acquire.locators().first().cloned();
                        let acquired = build_verified_piece_acquisition_output(
                            VerifiedPieceAcquisitionOutputOverrides {
                                form: Some(params.plan_params.computed_output_form()),
                                target: Some(target),
                                active_locator,
                                ..VerifiedPieceAcquisitionOutputOverrides::default()
                            },
                        );
                        TransportFamilyOutput::VerifiedPiecesAcquired(acquired)
                    }
                    TransportTransferEnvelope::TranslateRootToLocator(_)
                    | TransportTransferEnvelope::StageVerifiedObjectForSeeding(_) => {
                        build_transport_family_output(TransportFamilyOutputOverrides::default())
                    }
                };
                Box::pin(ready(Ok(out)))
            }
        }
    }
}

pub(super) fn make_transport_deps(behavior: TransportStubBehavior) -> TransportCallDeps {
    let port: Arc<dyn ITransportPort> = Arc::new(StubTransportPort { behavior });
    build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, port)]),
        TransportCallDepsOverrides,
    )
}

#[derive(Clone, Copy)]
pub(super) enum SeedHostStubBehavior {
    ReadyWithRoot(CtMerkle512Root),
}

struct StubSeedHostPort {
    behavior: SeedHostStubBehavior,
}

impl ISeedHostPort for StubSeedHostPort {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        _payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        match self.behavior {
            SeedHostStubBehavior::ReadyWithRoot(ct_root) => match params.plan_params.operation() {
                SeedHostOperationKind::InspectArchive => {
                    let root_prod =
                        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                            form: Some(MerkleRootForm::Ciphertext {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                            view: Some(MerkleRootView::Ciphertext {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                root: ct_root.into_merkle_root(),
                            }),
                        });
                    let holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
                        object_root: Some(root_prod),
                        ..SeedHostHoldingRecordOverrides::default()
                    });
                    Box::pin(ready(Ok(make_archive_output(vec![holding]))))
                }
                SeedHostOperationKind::PinCustody
                | SeedHostOperationKind::FinalizeCustody
                | SeedHostOperationKind::CompensateCustody
                | SeedHostOperationKind::UpdateHoldingPolicy
                | SeedHostOperationKind::EvictVoluntary
                | SeedHostOperationKind::ChallengeCustody => Box::pin(ready(Ok(
                    build_seed_host_output(SeedHostOutputOverrides::default()),
                ))),
            },
        }
    }
}

fn make_archive_output(
    holdings: Vec<seed_host_port::declaration::SeedHostHoldingRecord>,
) -> SeedHostOutput {
    build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::ArchiveSnapshot { holdings }),
        ..SeedHostOutputOverrides::default()
    })
}

pub(super) fn make_seed_host_deps(behavior: SeedHostStubBehavior) -> SeedHostCallDeps {
    let port: Arc<dyn ISeedHostPort> = Arc::new(StubSeedHostPort { behavior });
    build_seed_host_call_deps(
        BTreeMap::from([(SeedHostIdentifier::Owned, port)]),
        SeedHostCallDepsOverrides,
    )
}

#[derive(Clone, Copy)]
pub(super) enum CustodyStubBehavior {
    CredentialHeld,
    ValueRefusal,
}

struct StubCustodyPort {
    behavior: CustodyStubBehavior,
}

impl ICustodyPort for StubCustodyPort {
    fn invoke<'a>(
        &'a self,
        params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        match self.behavior {
            CustodyStubBehavior::CredentialHeld => {
                let blob_header = build_custody_blob_header(CustodyBlobHeaderOverrides {
                    device_role: Some(DeviceRole::Root),
                    record_kind: Some(CustodyRecordKind::RecipientEnvelopeSecret),
                    derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
                    principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    ..CustodyBlobHeaderOverrides::default()
                });
                let resp: ReadCustodiedMaterialResponse = build_read_custodied_material_response(
                    ReadCustodiedMaterialResponseOverrides {
                        device_role: Some(DeviceRole::Root),
                        material: Some(CustodiedMaterialView::RecipientEnvelopeSecret {
                            blob_header,
                            recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
                            public_key: build_envelope_public_key_product(
                                EnvelopePublicKeyProductConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                                    ),
                                    view: None,
                                },
                            ),
                            secret_key: build_envelope_secret_key_product(
                                EnvelopeSecretKeyProductConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                                    ),
                                    view: None,
                                },
                            ),
                        }),
                    },
                );
                Box::pin(ready(Ok(CustodyFamilyOutput::ReadCustodiedMaterial(
                    Box::new(resp),
                ))))
            }
            CustodyStubBehavior::ValueRefusal => {
                let key = payload.idempotency_key;
                let unconsumed = payload.into_unconsumed_inputs();
                let err = CustodyError::new(CustodyErrorInfallibleParams {
                    member_identifier: Some(CustodyIdentifier::Keyring),
                    operation_kind: Some(params.plan_params.operation_kind()),
                    spec: CustodyErrorSpec::PreCustodyRefusal {
                        disposition: PreCustodyDisposition::ValueRefusal,
                        detail: PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
                        unconsumed_inputs: unconsumed,
                    },
                });
                Box::pin(ready(Err(err)))
            }
        }
    }
}

pub(super) fn make_custody_deps(behavior: CustodyStubBehavior) -> CustodyCallDeps {
    let member = build_custody_call_member(
        Arc::new(StubCustodyPort { behavior }),
        CustodyCallMemberOverrides::default(),
    );
    build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    })
}
