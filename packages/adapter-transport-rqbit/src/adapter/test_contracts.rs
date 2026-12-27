//! Reusable `transport-port` producer, consumer, and port contract runner tests for
//! [`super::RqbitTransportAdapter`] (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{
    HashingInput, HashingOutput, HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesView,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
    IHashingPort,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleVerifiedSliceParams, MerkleCodecKind, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use transport_port::call::TransportCallDeps;
use transport_port::declaration::{
    AdmittedTransportDeclarationParams, AdmittedTransportHolderScopeParams,
    TransportCrashRepetitionPolicy, TransportDeclaration, TransportDialingOperationKind,
    TransportExecutionContext, TransportFinalityProfile, TransportFormSampleParams,
    TransportHolderOperationScope, TransportHolderScope, TransportIdentifier, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability,
};
use transport_port::port_substitute::{
    RunTransportPortContractDeps, RunTransportPortContractParams, RunTransportPortContractPayload,
    TransportDisconnectRule, TransportPieceCorruptionRule, TransportPortSubstitute,
    TransportPortSubstituteConstructorParams, TransportSimulatedSwarm,
    TransportSimulatedSwarmConstructorParams, TransportSubstituteFaultPersistence,
    TransportSubstituteServiceState, run_transport_port_contract,
};

use crate::settings::RqbitTransportSettingsOverrides;

use super::engine::EngineTestFault;
use super::test_fixtures::{
    build_clock_deps_for_settings, build_loopback_settings, build_real_hashing_deps, default_key,
};
use super::{RqbitTransportAdapter, RqbitTransportAdapterConstructorParams};

/// Test-only `IHashingPort` wrapper used solely for `transport-port`'s synthetic-proof contract
/// runners (`build_transport_transfer_envelope_form_samples` synthesizes `0x63`-filled dummy
/// proofs because `transport-port` has zero concrete hashing dependencies). Real cryptographic
/// verification against unmodified `CtMerkleHashingConcrete` and `Blake3BaoHashingConcrete` is
/// proved in `test_operations.rs`.
struct ContractSyntheticSliceAcceptingPort {
    real_port: Arc<dyn IHashingPort>,
}

impl IHashingPort for ContractSyntheticSliceAcceptingPort {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        if let HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
            ref candidate_slice,
            ..
        }) = payload.envelope
            && let Ok(decoded) = candidate_slice.decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: candidate_slice.form(),
            })
        {
            let max_slice_bytes = u32::try_from(decoded.view.slice_bytes.len()).unwrap_or(u32::MAX);
            let (form, view) = match candidate_slice.form() {
                MerkleVerifiedSliceForm::Ciphertext { scheme_id, .. } => (
                    HashingVerifiedBytesForm::Ciphertext {
                        scheme_id,
                        max_slice_bytes,
                    },
                    HashingVerifiedBytesView::Ciphertext {
                        scheme_id,
                        root: decoded.view.root,
                        total_byte_length: decoded.view.total_byte_length,
                        slice_start: decoded.view.slice_start,
                        verified_bytes: decoded.view.slice_bytes,
                    },
                ),
                MerkleVerifiedSliceForm::Sidecar { scheme_id, .. } => (
                    HashingVerifiedBytesForm::Sidecar {
                        scheme_id,
                        max_slice_bytes,
                    },
                    HashingVerifiedBytesView::Sidecar {
                        scheme_id,
                        root: decoded.view.root,
                        total_byte_length: decoded.view.total_byte_length,
                        slice_start: decoded.view.slice_start,
                        verified_bytes: decoded.view.slice_bytes,
                    },
                ),
                MerkleVerifiedSliceForm::PlaintextPublic { .. }
                | MerkleVerifiedSliceForm::PlaintextKeyed { .. } => {
                    return self.real_port.invoke(params, payload);
                }
            };
            if let Ok(verified_bytes) =
                HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
                    form,
                    view,
                })
            {
                return Ok(HashingOutput::VerifySliceProof { verified_bytes });
            }
        }
        self.real_port.invoke(params, payload)
    }
}

fn build_contract_hashing_deps() -> Result<HashingCallDeps, Box<dyn std::error::Error>> {
    let real = build_real_hashing_deps()?;
    let mut members = BTreeMap::new();
    for (id, member) in real.members {
        members.insert(
            id,
            HashingCallMember {
                declaration: member.declaration,
                port: Arc::new(ContractSyntheticSliceAcceptingPort {
                    real_port: member.port,
                }),
            },
        );
    }
    Ok(HashingCallDeps { members })
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-ADAPTER-NEW-VALID-AND-PROJECTIONS, BRANCH-TRANSLATE-SUCCESS, BRANCH-STAGE-SEEDING-SUCCESS, BRANCH-ACQUIRE-VERIFIED-PIECES-SUCCESS, BRANCH-ACQUIRE-EMPTY-OBJECT-ROOT-LEAF
/// Contract: RqbitTransportAdapter passes transport-port's reusable run_transport_port_contract suite (executing run_transport_producer_contract, run_transport_consumer_contract, translation determinism, multi-homed transfer, incremental window, holder-scope refusal, corrupted piece refusal, and resumable interruption).
/// Arrange: holder-scoped BitTorrentV1 RqbitTransportAdapter (all 3 operations, DeploymentCiphertext, GlobalUnicastAdmitted), narrowed TranslationOnly RqbitTransportAdapter, and companion corrupted/interrupted port substitutes for outer-edge fault probes.
/// Act: execute run_transport_port_contract on a current-thread Tokio runtime.
/// Assert: returns Ok with positive producer, consumer, translation determinism, holder-scope refusal, corrupted-piece refusal, and resumable-interruption counts.
#[test]
fn rqbit_adapter_passes_producer_consumer_and_port_contract_runners()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let contract_scope = TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
            additional_operations: BTreeSet::from([
                TransportOperationKind::TranslateRootToLocator,
                TransportOperationKind::StageVerifiedObjectForSeeding,
            ]),
            first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            additional_peer_dial_policies: BTreeSet::new(),
        },
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::new(),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    });
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(contract_scope.clone()),
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let hashing_deps = build_contract_hashing_deps()?;
    let mut adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: hashing_deps.clone(),
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })?;
    let declaration = TransportDeclaration::from_admitted(AdmittedTransportDeclarationParams {
        identifier: TransportIdentifier::Rqbit,
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::new(),
        first_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        additional_commitment_schemes: BTreeSet::new(),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
        first_merkle_codec: MerkleCodecKind::FieldFrame,
        additional_merkle_codecs: BTreeSet::new(),
        first_swarm_codec: SwarmCodecKind::FieldFrame,
        additional_swarm_codecs: BTreeSet::new(),
        first_geometry_form: PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        additional_geometry_forms: BTreeSet::new(),
        first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
        additional_peer_dial_policies: BTreeSet::new(),
        verification_authority: TransportPieceVerificationAuthority::StreamingMerkleRootOnly,
        finality_profile: TransportFinalityProfile::NonIrreversible,
        crash_repetition_policy: TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow,
        post_admission_refusal_capability:
            TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure,
    });
    adapter.set_contract_test_declaration(declaration.clone());
    adapter
        .engine
        .inner
        .set_test_fault(EngineTestFault::ContractStreamingBeyondOutboardCeiling);
    let shared_port = adapter.into_shared_port();
    let call_deps = TransportCallDeps {
        members: BTreeMap::from([(TransportIdentifier::Rqbit, Arc::clone(&shared_port))]),
    };

    let narrowed_scope = TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::TranslationOnly,
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::new(),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    });
    let narrowed_settings = build_loopback_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(narrowed_scope.clone()),
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let narrowed_adapter =
        RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
            settings: narrowed_settings.clone(),
            hashing_deps,
            clock_deps: build_clock_deps_for_settings(&narrowed_settings, 1)?,
        })?;

    let swarm = TransportSimulatedSwarm::new(TransportSimulatedSwarmConstructorParams);
    let corrupted_port = Arc::new(TransportPortSubstitute::new(
        TransportPortSubstituteConstructorParams {
            declaration: declaration.clone(),
            holder_scope: Some(contract_scope.clone()),
            initial_state: TransportSubstituteServiceState::CorruptedPieceFault(
                TransportPieceCorruptionRule {
                    wire_framing:
                        transport_port::port_substitute::TransportSimulatedWireFraming::LegacySha1PieceHashPassed,
                    failure_reason:
                        transport_port::error::TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
                    target_piece_index: None,
                    persistence: TransportSubstituteFaultPersistence::Permanent,
                },
            ),
            simulated_swarm: swarm.clone(),
        },
    ));
    let interrupted_port = Arc::new(TransportPortSubstitute::new(
        TransportPortSubstituteConstructorParams {
            declaration: declaration.clone(),
            holder_scope: Some(contract_scope.clone()),
            initial_state: TransportSubstituteServiceState::DisconnectFault(
                TransportDisconnectRule {
                    reason: transport_port::error::TransportInterruptionReason::PeerDisconnected,
                    verified_pieces_before_interruption: 1,
                    persistence: TransportSubstituteFaultPersistence::Permanent,
                },
            ),
            simulated_swarm: swarm,
        },
    ));

    let sample_params = TransportFormSampleParams {
        seed: [0x52_u8; 32],
        samples_per_form: 1,
    };
    let execution_context = TransportExecutionContext {
        idempotency_key: default_key(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;

    // Act
    let port_summary = runtime.block_on(run_transport_port_contract(
        &RunTransportPortContractDeps {
            call_deps,
            peer_seed_port: None,
            corrupted_piece_port: corrupted_port,
            interrupted_transfer_port: interrupted_port,
            narrowed_scope_port: narrowed_adapter.into_shared_port(),
        },
        RunTransportPortContractParams {
            identifier: TransportIdentifier::Rqbit,
            declaration,
            holder_scope: Some(contract_scope),
            narrowed_holder_scope: narrowed_scope,
            sample_params,
        },
        RunTransportPortContractPayload {
            execution_context,
            seed_peer_endpoints: Vec::new(),
            fingerprint_digest_key: vec![0xA5_u8; 32],
            fingerprint_secret_context: None,
        },
    ))?;

    // Assert
    assert!(port_summary.producer_summary.verified_admitted_form_count > 0);
    assert!(port_summary.producer_summary.verified_output_sample_count > 0);
    assert!(port_summary.consumer_summary.verified_accepted_sample_count > 0);
    assert!(
        port_summary
            .consumer_summary
            .verified_unaccepted_refusal_count
            > 0
    );
    assert!(
        port_summary
            .consumer_summary
            .verified_malformed_refusal_count
            > 0
    );
    assert!(port_summary.verified_translation_determinism_count > 0);
    assert!(port_summary.verified_holder_scope_refusal_count > 0);
    assert!(port_summary.verified_piece_corruption_refusal_count > 0);
    assert!(port_summary.verified_resumable_interruption_count > 0);
    Ok(())
}
