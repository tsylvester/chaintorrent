//! Root-to-locator translation determinism and ciphertext-versus-sidecar object isolation verification phase (`TransportPortContractPhase::RootTranslationAndObjectIsolation`) for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).

use protocol_products::piece_geometry::{PieceIndex, PieceIndexConstructorParams};

use crate::call::{TransportCallParams, TransportCallPayload, call_transport};
use crate::declaration::{
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, TransportDeclarationError, TransportFamilyOutput,
    TransportOperationKind, TransportStagePlanParams, TransportTransferEnvelope,
    ValidateAcquisitionOutputAgainstRequestParams, ValidateTransportFamilyOutputParams,
    ValidateTransportTransferEnvelopeParams, VerifiedPieceAcquisitionOutput,
    VerifiedPieceBatchPayload, arb_malformed_transport_transfer_envelope_for_form,
    malformed_transport_transfer_envelope_regression_fixtures,
};
use crate::error::TransportDisposition;
use crate::port::{SharedTransportPort, TransportPortParams, TransportPortPayload};

use super::interface::{
    InternalAcquisitionOutputReturn, InternalPieceBytesReturn, InternalPortContractCountReturn,
    RunTransportPortContractDeps, RunTransportPortContractParams, RunTransportPortContractPayload,
    TransportPortContractPhase,
};
use super::interface_violation::TransportPortContractViolation;
use super::port_contract_helpers::{
    SeedInvokeInput, check_phase_acceptance, increment_phase_counter, invoke_seeder_or_subject_seed,
};
use super::port_contract_synthesis::{
    build_contract_locator, build_lightweight_translation_samples, encode_contract_seed_peers,
    synthesize_contract_target,
};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

pub(super) struct PortPhaseContext<'a> {
    pub(super) deps: &'a RunTransportPortContractDeps,
    pub(super) subject_port: &'a SharedTransportPort,
    pub(super) params: &'a RunTransportPortContractParams,
    pub(super) payload: &'a RunTransportPortContractPayload,
    pub(super) admitted_plans: &'a [TransportStagePlanParams],
}

pub(super) fn draw_malformed_for_plan(
    plan: TransportStagePlanParams,
    seed: [u8; 32],
    salt: u8,
) -> Option<TransportTransferEnvelope> {
    static REGRESSION_FIXTURES: std::sync::OnceLock<Vec<TransportTransferEnvelope>> =
        std::sync::OnceLock::new();
    let expected_form = plan.expected_input_form();
    let fixtures =
        REGRESSION_FIXTURES.get_or_init(malformed_transport_transfer_envelope_regression_fixtures);
    for fixture in fixtures {
        if fixture.form() == expected_form
            && fixture
                .validate_receipt(ValidateTransportTransferEnvelopeParams {
                    accepted_form: expected_form,
                })
                .is_err()
        {
            return Some(fixture.clone());
        }
    }
    let strategy = arb_malformed_transport_transfer_envelope_for_form(expected_form);
    let mut salted = seed;
    salted[0] ^= salt;
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 16,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &salted),
    );
    for _ in 0_u8..16_u8 {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            let candidate = tree.current();
            if candidate.form() == expected_form
                && candidate
                    .validate_receipt(ValidateTransportTransferEnvelopeParams {
                        accepted_form: expected_form,
                    })
                    .is_err()
            {
                return Some(candidate);
            }
        }
    }
    None
}

pub(super) fn extract_reassembled_piece_bytes(
    output: &VerifiedPieceAcquisitionOutput,
    phase: TransportPortContractPhase,
) -> InternalPieceBytesReturn {
    match output.verified_payload() {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => Ok(Vec::new()),
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            let mut buffers = Vec::with_capacity(pieces.len());
            for piece in pieces {
                let bytes = piece.reassemble_verified_bytes().map_err(|error| {
                    TransportPortContractViolation::PortOutputValidationFailed {
                        phase,
                        error: Box::new(error),
                    }
                })?;
                buffers.push(bytes);
            }
            Ok(buffers)
        }
    }
}

pub(super) async fn invoke_verified_acquire(
    ctx: &PortPhaseContext<'_>,
    acquire_plan: TransportStagePlanParams,
    acquire_req: PieceAcquisitionTransferEnvelope,
    phase: TransportPortContractPhase,
) -> InternalAcquisitionOutputReturn {
    let output = call_transport(
        &ctx.deps.call_deps,
        TransportCallParams {
            identifier: ctx.params.identifier,
            plan_params: acquire_plan,
        },
        TransportCallPayload {
            execution_context: ctx.payload.execution_context,
            envelope: TransportTransferEnvelope::AcquireVerifiedPieces(acquire_req.clone()),
        },
    )
    .await
    .map_err(
        |error| TransportPortContractViolation::PortOperationFailed {
            phase,
            stage_plan_params: Box::new(acquire_plan),
            error: Box::new(error),
        },
    )?;

    match output {
        TransportFamilyOutput::VerifiedPiecesAcquired(acquired) => {
            let _ = acquired
                .validate_against_request(ValidateAcquisitionOutputAgainstRequestParams {
                    accepted_form: acquire_plan.computed_output_form(),
                    request: &acquire_req,
                })
                .map_err(
                    |error| TransportPortContractViolation::PortOutputValidationFailed {
                        phase,
                        error: Box::new(error),
                    },
                )?;
            Ok(acquired)
        }
        TransportFamilyOutput::LocatorTranslated(_)
        | TransportFamilyOutput::ObjectStagedForSeeding(_) => {
            Err(TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(TransportDeclarationError::VerifiedOutputFormMismatch {
                    expected_form: acquire_plan.computed_output_form(),
                    actual_form: output.form(),
                }),
            })
        }
    }
}

pub(super) async fn verify_translation_determinism_and_isolation(
    ctx: &PortPhaseContext<'_>,
    primary_seed_plan: TransportStagePlanParams,
    primary_acquire_plan: TransportStagePlanParams,
) -> InternalPortContractCountReturn {
    let phase = TransportPortContractPhase::RootTranslationAndObjectIsolation;
    let exec_scope = ctx.payload.execution_context.idempotency_key.scope_kind();
    let mut verified_count: usize = 0;

    let translate_plans: Vec<TransportStagePlanParams> = ctx
        .admitted_plans
        .iter()
        .copied()
        .filter(|plan| plan.operation_kind() == TransportOperationKind::TranslateRootToLocator)
        .take(2)
        .collect();

    for translate_plan in translate_plans {
        check_phase_acceptance(
            &ctx.params.declaration,
            ctx.params.holder_scope.as_ref(),
            translate_plan,
            exec_scope,
            phase,
        )?;
        let samples = build_lightweight_translation_samples(translate_plan, phase)?;
        for sample in samples {
            let first_out = call_transport(
                &ctx.deps.call_deps,
                TransportCallParams {
                    identifier: ctx.params.identifier,
                    plan_params: translate_plan,
                },
                TransportCallPayload {
                    execution_context: ctx.payload.execution_context,
                    envelope: sample.clone(),
                },
            )
            .await
            .map_err(
                |error| TransportPortContractViolation::PortOperationFailed {
                    phase,
                    stage_plan_params: Box::new(translate_plan),
                    error: Box::new(error),
                },
            )?;
            let second_out = call_transport(
                &ctx.deps.call_deps,
                TransportCallParams {
                    identifier: ctx.params.identifier,
                    plan_params: translate_plan,
                },
                TransportCallPayload {
                    execution_context: ctx.payload.execution_context,
                    envelope: sample,
                },
            )
            .await
            .map_err(
                |error| TransportPortContractViolation::PortOperationFailed {
                    phase,
                    stage_plan_params: Box::new(translate_plan),
                    error: Box::new(error),
                },
            )?;

            for out in [&first_out, &second_out] {
                let _ = out
                    .validate_receipt(ValidateTransportFamilyOutputParams {
                        accepted_form: translate_plan.computed_output_form(),
                    })
                    .map_err(|error| {
                        TransportPortContractViolation::PortOutputValidationFailed {
                            phase,
                            error: Box::new(error),
                        }
                    })?;
            }

            let (
                TransportFamilyOutput::LocatorTranslated(first_trans),
                TransportFamilyOutput::LocatorTranslated(second_trans),
            ) = (first_out, second_out)
            else {
                return Err(TransportPortContractViolation::PortOutputValidationFailed {
                    phase,
                    error: Box::new(TransportDeclarationError::VerifiedOutputFormMismatch {
                        expected_form: translate_plan.computed_output_form(),
                        actual_form: primary_acquire_plan.computed_output_form(),
                    }),
                });
            };
            if first_trans.locator() != second_trans.locator() {
                return Err(
                    TransportPortContractViolation::NonDeterministicRootToLocatorTranslation {
                        identifier: ctx.params.identifier,
                        initial_locator: Box::new(first_trans.locator().clone()),
                        repeated_locator: Box::new(second_trans.locator().clone()),
                    },
                );
            }
            verified_count = increment_phase_counter(verified_count, phase)?;
        }
    }

    // Positive Ciphertext versus HeaderSidecar object isolation when both roles are admitted.
    if let Some(sidecar_pair) = find_matching_network_pair_for_role(
        ctx.admitted_plans,
        protocol_products::merkle_commitment::MerkleObjectRole::Sidecar,
    ) && primary_seed_plan
        .target_form()
        .object_kind
        .merkle_object_role()
        == protocol_products::merkle_commitment::MerkleObjectRole::Ciphertext
        && sidecar_pair.seed_plan.target_form().commitment_scheme_id
            == primary_seed_plan.target_form().commitment_scheme_id
    {
        let sidecar_seed_plan = sidecar_pair.seed_plan;
        let sidecar_acquire_plan = sidecar_pair.acquire_plan;
        let piece_zero =
            PieceIndex::try_new(PieceIndexConstructorParams { index: 0 }).map_err(|err| {
                TransportPortContractViolation::PortOutputValidationFailed {
                    phase,
                    error: Box::new(TransportDeclarationError::PieceGeometry(err)),
                }
            })?;
        let ct_target = synthesize_contract_target(
            primary_seed_plan.target_form(),
            0xB4_u8,
            0x31_u8,
            1,
            phase,
        )?;
        let sidecar_target = synthesize_contract_target(
            sidecar_seed_plan.target_form(),
            0xB4_u8,
            0x31_u8,
            1,
            phase,
        )?;
        let ct_loc = build_contract_locator(
            &ct_target,
            primary_seed_plan.locator_kind(),
            primary_seed_plan.swarm_codec_kind(),
            0x51_u8,
            Some(String::from("https://ct-isolation.example.org:8443")),
            phase,
        )?;
        let sidecar_loc = build_contract_locator(
            &sidecar_target,
            sidecar_seed_plan.locator_kind(),
            sidecar_seed_plan.swarm_codec_kind(),
            0x51_u8,
            Some(String::from("https://sidecar-isolation.example.org:8443")),
            phase,
        )?;
        let ct_peers = encode_contract_seed_peers(
            &ct_target,
            primary_seed_plan.peer_dial_policy(),
            primary_seed_plan.swarm_codec_kind(),
            &ctx.payload.seed_peer_endpoints,
        );
        let sidecar_peers = encode_contract_seed_peers(
            &sidecar_target,
            sidecar_seed_plan.peer_dial_policy(),
            sidecar_seed_plan.swarm_codec_kind(),
            &ctx.payload.seed_peer_endpoints,
        );
        let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
            call_deps: &ctx.deps.call_deps,
            peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
            identifier: ctx.params.identifier,
            execution_context: ctx.payload.execution_context,
            seed_plan: primary_seed_plan,
            target: &ct_target,
            locators: vec![ct_loc.clone()],
            selected_indices: None,
            payload_fill_seed: 0x33_u8,
            candidate_peers: ct_peers.clone(),
            phase,
        })
        .await?;
        let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
            call_deps: &ctx.deps.call_deps,
            peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
            identifier: ctx.params.identifier,
            execution_context: ctx.payload.execution_context,
            seed_plan: sidecar_seed_plan,
            target: &sidecar_target,
            locators: vec![sidecar_loc.clone()],
            selected_indices: None,
            payload_fill_seed: 0x77_u8,
            candidate_peers: sidecar_peers.clone(),
            phase,
        })
        .await?;

        let ct_acq_req =
            PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
                form: primary_acquire_plan.expected_input_form(),
                target: ct_target.clone(),
                locators: vec![ct_loc],
                selection: PieceAcquisitionSelection::MissingPieces {
                    piece_indices: vec![piece_zero],
                },
                candidate_peers: ct_peers,
            })
            .map_err(|error| {
                TransportPortContractViolation::PortOutputValidationFailed {
                    phase,
                    error: Box::new(error),
                }
            })?;
        let sidecar_acq_req =
            PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
                form: sidecar_acquire_plan.expected_input_form(),
                target: sidecar_target.clone(),
                locators: vec![sidecar_loc],
                selection: PieceAcquisitionSelection::MissingPieces {
                    piece_indices: vec![piece_zero],
                },
                candidate_peers: sidecar_peers,
            })
            .map_err(|error| {
                TransportPortContractViolation::PortOutputValidationFailed {
                    phase,
                    error: Box::new(error),
                }
            })?;

        let ct_acq = invoke_verified_acquire(ctx, primary_acquire_plan, ct_acq_req, phase).await?;
        let sidecar_acq =
            invoke_verified_acquire(ctx, sidecar_acquire_plan, sidecar_acq_req.clone(), phase)
                .await?;
        let ct_bytes = extract_reassembled_piece_bytes(&ct_acq, phase)?;
        let sidecar_bytes = extract_reassembled_piece_bytes(&sidecar_acq, phase)?;
        if ct_bytes == sidecar_bytes {
            return Err(TransportPortContractViolation::MultiHomedObjectDivergence {
                identifier: ctx.params.identifier,
                expected_root: Box::new(ct_target.decoded_root()),
                actual_root: Box::new(sidecar_target.decoded_root()),
            });
        }

        // Cross-role envelope against ciphertext stage plan must fail under ValueRefusal.
        match ctx
            .subject_port
            .invoke(
                TransportPortParams {
                    plan_params: primary_acquire_plan,
                },
                TransportPortPayload {
                    execution_context: ctx.payload.execution_context,
                    envelope: TransportTransferEnvelope::AcquireVerifiedPieces(sidecar_acq_req),
                },
            )
            .await
        {
            Ok(out) => {
                return Err(
                    TransportPortContractViolation::ExpectedPortRefusalAccepted {
                        phase,
                        stage_plan_params: Box::new(primary_acquire_plan),
                        output_form: out.form(),
                    },
                );
            }
            Err(error) => {
                if error.disposition() != TransportDisposition::ValueRefusal {
                    return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                        phase,
                        expected_disposition: TransportDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                        error: Box::new(error),
                    });
                }
            }
        }
        verified_count = increment_phase_counter(verified_count, phase)?;
    }

    // Direct cross-target / malformed envelope refusal under ValueRefusal for every declaration.
    if let Some(malformed_env) =
        draw_malformed_for_plan(primary_acquire_plan, ctx.params.sample_params.seed, 0x3D_u8)
    {
        match ctx
            .subject_port
            .invoke(
                TransportPortParams {
                    plan_params: primary_acquire_plan,
                },
                TransportPortPayload {
                    execution_context: ctx.payload.execution_context,
                    envelope: malformed_env,
                },
            )
            .await
        {
            Ok(out) => {
                return Err(
                    TransportPortContractViolation::ExpectedPortRefusalAccepted {
                        phase,
                        stage_plan_params: Box::new(primary_acquire_plan),
                        output_form: out.form(),
                    },
                );
            }
            Err(error) => {
                if error.disposition() != TransportDisposition::ValueRefusal {
                    return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                        phase,
                        expected_disposition: TransportDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                        error: Box::new(error),
                    });
                }
            }
        }
        verified_count = increment_phase_counter(verified_count, phase)?;
    }

    Ok(verified_count)
}

#[derive(Clone, Copy)]
pub(super) struct MatchedNetworkStagePlanPair {
    pub(super) seed_plan: TransportStagePlanParams,
    pub(super) acquire_plan: TransportStagePlanParams,
}

pub(super) fn find_primary_network_pair(
    admitted_plans: &[TransportStagePlanParams],
) -> Option<MatchedNetworkStagePlanPair> {
    if let Some(ct_pair) = find_matching_network_pair_for_role(
        admitted_plans,
        protocol_products::merkle_commitment::MerkleObjectRole::Ciphertext,
    ) {
        return Some(ct_pair);
    }
    find_matching_network_pair_for_role(
        admitted_plans,
        protocol_products::merkle_commitment::MerkleObjectRole::Sidecar,
    )
}

pub(super) fn find_matching_network_pair_for_role(
    admitted_plans: &[TransportStagePlanParams],
    desired_role: protocol_products::merkle_commitment::MerkleObjectRole,
) -> Option<MatchedNetworkStagePlanPair> {
    for &seed_plan in admitted_plans {
        if seed_plan.operation_kind() != TransportOperationKind::StageVerifiedObjectForSeeding
            || seed_plan.target_form().object_kind.merkle_object_role() != desired_role
        {
            continue;
        }
        for &acquire_plan in admitted_plans {
            if acquire_plan.operation_kind() == TransportOperationKind::AcquireVerifiedPieces
                && acquire_plan.target_form() == seed_plan.target_form()
                && acquire_plan.locator_kind() == seed_plan.locator_kind()
                && acquire_plan.swarm_codec_kind() == seed_plan.swarm_codec_kind()
            {
                return Some(MatchedNetworkStagePlanPair {
                    seed_plan,
                    acquire_plan,
                });
            }
        }
    }
    None
}
