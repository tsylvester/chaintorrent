//! Test-only remote port harnesses wiring real `concrete-chain-forms-evm`, deterministic `Pq` chain-forms substitute, `ChainPortSubstitute`, `Discovery`, `Transport`, `SeedHost`, `Custody`, and `Submission` substitutes.

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::Arc;

use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallDepsOverrides, build_chain_forms_call_deps,
};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainIntentTranscriptConstructorParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainWordLayout, build_chain_intent_transcript_product,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsMemberContext,
    ChainFormsRefusalDetail, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
    EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
    EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
    ExtractSignedIntentTranscriptInvocationEnvelope, ExtractSignedIntentTranscriptOutput,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptReturn, ExtractedIntentSignerSummaryOverrides, IChainFormsPort,
    build_extracted_intent_signer_summary,
};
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
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
};
use custody_port::call::{
    CustodyCallDeps, CustodyCallDepsOverrides, CustodyCallMemberOverrides, build_custody_call_deps,
    build_custody_call_member,
};
use custody_port::declaration::{
    CustodyBlobHeaderOverrides, CustodyDerivationBranch, CustodyIdentifier, CustodyRecordKind,
    DeviceRole, RecipientEnvelopeAlgebra, build_custody_blob_header,
};
use custody_port::port::{
    CustodiedMaterialView, CustodyCallFuture, CustodyFamilyInput, CustodyFamilyOutput,
    CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload, ICustodyPort,
    ReadCustodiedMaterialResponse, ReadCustodiedMaterialResponseOverrides,
    build_read_custodied_material_response,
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
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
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
use submission_port::declaration::{
    SubmissionIdentifier, SubmissionReceiptConstructorParamsOverrides, build_submission_receipt,
};
use submission_port::port::{
    ISubmissionPort, SubmissionOutput, SubmissionPortFuture, SubmissionPortParams,
    SubmissionPortPayload,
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

use super::interface::OwnedSubmissionMemberMap;
use super::test_harness_local::{make_clock_deps, root_with_byte};

struct PqChainFormsStub;

fn pq_stub_refusal(
    op: ChainFormsOperationKind,
    payload_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
) -> ChainFormsError {
    ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            operation: op,
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            stage_key: ChainFormsStageKeyContext::Bound(payload_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    })
}

impl IChainFormsPort for PqChainFormsStub {
    fn derive_principal(
        &self,
        _params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        Err(pq_stub_refusal(
            ChainFormsOperationKind::DerivePrincipal,
            payload.idempotency_key,
        ))
    }

    fn encode_statement_transcript(
        &self,
        _params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        Err(pq_stub_refusal(
            ChainFormsOperationKind::EncodeStatementTranscript,
            payload.idempotency_key,
        ))
    }

    fn encode_unsigned_intent_transcript(
        &self,
        _params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        Err(pq_stub_refusal(
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            payload.idempotency_key,
        ))
    }

    fn assemble_signed_intent(
        &self,
        _params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        Err(pq_stub_refusal(
            ChainFormsOperationKind::AssembleSignedIntent,
            payload.idempotency_key,
        ))
    }

    fn extract_signed_intent_transcript(
        &self,
        _params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        match payload.envelope {
            ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(input) => {
                let transcript = build_chain_intent_transcript_product(
                    ChainIntentTranscriptConstructorParamsOverrides {
                        form_descriptor: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                        ..ChainIntentTranscriptConstructorParamsOverrides::default()
                    },
                );
                let signer_summary = build_extracted_intent_signer_summary(
                    ExtractedIntentSignerSummaryOverrides::default(),
                );
                Ok(ExtractSignedIntentTranscriptOutput {
                    intent_transcript_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                    word_layout: ChainWordLayout::PqWords512,
                    intent_transcript: transcript,
                    signer_summary,
                    signed_intent: input.signed_intent,
                })
            }
            ExtractSignedIntentTranscriptInvocationEnvelope::ResumeByKey => Err(pq_stub_refusal(
                ChainFormsOperationKind::ExtractSignedIntentTranscript,
                payload.idempotency_key,
            )),
        }
    }
}

pub(super) fn make_real_chain_forms_deps() -> Result<ChainFormsCallDeps, String> {
    let evm_settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
    let evm_concrete: Arc<dyn IChainFormsPort> = Arc::new(EvmChainFormsConcrete::new(
        EvmChainFormsConcreteConstructorParams {
            settings: evm_settings,
        },
    ));
    let pq_port: Arc<dyn IChainFormsPort> = Arc::new(PqChainFormsStub);
    Ok(build_chain_forms_call_deps(
        BTreeMap::from([
            (ChainFormsIdentifier::Evm, evm_concrete),
            (ChainFormsIdentifier::Pq, pq_port),
        ]),
        ChainFormsCallDepsOverrides::default(),
    ))
}

pub(super) fn make_quorum_view_deps() -> Result<ReadQuorumViewDeps, String> {
    let mut endpoints = Vec::new();
    for idx in 0_u8..3_u8 {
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
    Ok(build_read_quorum_view_deps(
        chain_deps,
        make_clock_deps()?,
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

struct ReadyTransportPort;

impl ITransportPort for ReadyTransportPort {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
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

pub(super) fn make_transport_deps() -> TransportCallDeps {
    let port: Arc<dyn ITransportPort> = Arc::new(ReadyTransportPort);
    build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, port)]),
        TransportCallDepsOverrides,
    )
}

struct ReadySeedHostPort;

impl ISeedHostPort for ReadySeedHostPort {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        _payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        let ct_root = root_with_byte(0x42);
        let output: SeedHostOutput = match params.plan_params.operation() {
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
                build_seed_host_output(SeedHostOutputOverrides {
                    payload: Some(SeedHostOutputPayload::ArchiveSnapshot {
                        holdings: vec![holding],
                    }),
                    ..SeedHostOutputOverrides::default()
                })
            }
            SeedHostOperationKind::PinCustody => {
                let scheme_id = params.plan_params.commitment_scheme_id();
                let merkle_codec_kind = params.plan_params.merkle_codec_kind();
                let swarm_codec_kind = params.plan_params.swarm_codec_kind();
                let locator_kind = params.plan_params.emitted_locator_kind();
                let root_prod =
                    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                        form: Some(MerkleRootForm::Ciphertext {
                            scheme_id,
                            codec_kind: merkle_codec_kind,
                        }),
                        view: None,
                    });
                let loc_form = match locator_kind {
                    SwarmLocatorKind::BitTorrentV1 => SwarmLocatorForm::BitTorrentV1RootOnly {
                        scheme_id,
                        codec_kind: swarm_codec_kind,
                    },
                    SwarmLocatorKind::MerkleStreamNative => {
                        SwarmLocatorForm::MerkleStreamRootOnly {
                            scheme_id,
                            codec_kind: swarm_codec_kind,
                        }
                    }
                };
                let locator =
                    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(loc_form),
                        view: None,
                    });
                let holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
                    object_root: Some(root_prod),
                    holding_kind: params.plan_params.holding_kind(),
                    locators: Some(vec![locator]),
                    ..SeedHostHoldingRecordOverrides::default()
                });
                build_seed_host_output(SeedHostOutputOverrides {
                    payload: Some(SeedHostOutputPayload::CustodyPinned {
                        holding,
                        commit_receipt: None,
                    }),
                    ..SeedHostOutputOverrides::default()
                })
            }
            SeedHostOperationKind::FinalizeCustody
            | SeedHostOperationKind::CompensateCustody
            | SeedHostOperationKind::UpdateHoldingPolicy
            | SeedHostOperationKind::EvictVoluntary
            | SeedHostOperationKind::ChallengeCustody => {
                build_seed_host_output(SeedHostOutputOverrides::default())
            }
        };
        Box::pin(ready(Ok(output)))
    }
}

pub(super) fn make_seed_host_deps() -> SeedHostCallDeps {
    let port: Arc<dyn ISeedHostPort> = Arc::new(ReadySeedHostPort);
    build_seed_host_call_deps(
        BTreeMap::from([(SeedHostIdentifier::Owned, port)]),
        SeedHostCallDepsOverrides,
    )
}

struct ReadyCustodyPort;

impl ICustodyPort for ReadyCustodyPort {
    fn invoke<'a>(
        &'a self,
        _params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        let principal_id_form = match payload.envelope {
            CustodyInvocationEnvelope::Fresh(input) => match *input {
                CustodyFamilyInput::ReadCustodiedMaterial(req) => req.principal_id_form,
                CustodyFamilyInput::ProvisionRootAuthority(req) => req.principal_id_form,
                CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => req.principal_id_form,
                CustodyFamilyInput::PersistEntitlementEnvelope(req) => req.principal_id_form,
                CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(_)
                | CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(_)
                | CustodyFamilyInput::FinalizeVerifiedUpgrade(_)
                | CustodyFamilyInput::RecoverRootFromHolderSeed(_)
                | CustodyFamilyInput::PurgeRevokedDeviceCustody(_) => {
                    PrincipalIdFormDescriptor::EvmBytes20
                }
            },
            CustodyInvocationEnvelope::ResumeByKey => PrincipalIdFormDescriptor::EvmBytes20,
        };
        let blob_header = build_custody_blob_header(CustodyBlobHeaderOverrides {
            device_role: Some(DeviceRole::Root),
            record_kind: Some(CustodyRecordKind::RecipientEnvelopeSecret),
            derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
            principal_id_form: Some(principal_id_form),
            ..CustodyBlobHeaderOverrides::default()
        });
        let resp: ReadCustodiedMaterialResponse =
            build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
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
            });
        Box::pin(ready(Ok(CustodyFamilyOutput::ReadCustodiedMaterial(
            Box::new(resp),
        ))))
    }
}

pub(super) fn make_custody_deps() -> CustodyCallDeps {
    let member = build_custody_call_member(
        Arc::new(ReadyCustodyPort),
        CustodyCallMemberOverrides::default(),
    );
    build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    })
}

struct ReadySubmissionPort;

impl ISubmissionPort for ReadySubmissionPort {
    fn invoke<'a>(
        &'a self,
        _params: SubmissionPortParams,
        _payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let receipt =
            build_submission_receipt(SubmissionReceiptConstructorParamsOverrides::default());
        Box::pin(ready(Ok(SubmissionOutput::Receipt(receipt))))
    }
}

pub(super) fn make_submission_members() -> OwnedSubmissionMemberMap {
    let port: Arc<dyn ISubmissionPort> = Arc::new(ReadySubmissionPort);
    BTreeMap::from([
        (SubmissionIdentifier::Paymaster, Arc::clone(&port)),
        (SubmissionIdentifier::Relayer, port),
    ])
}
