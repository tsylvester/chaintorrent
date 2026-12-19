//! Multi-homed compatible-locator shared-object verification phase (`TransportPortContractPhase::MultiHomedSharedObjectTransfer`) for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).

use protocol_products::piece_geometry::{PieceIndex, PieceIndexConstructorParams};
use subtle::ConstantTimeEq;

use crate::declaration::{
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, TransportDeclarationError, TransportOperationKind,
    TransportStagePlanParams,
};

use super::interface::{
    InternalPortContractCountReturn, ReassembledPieceByteBuffer, TransportPortContractPhase,
};
use super::interface_violation::TransportPortContractViolation;
use super::port_contract_helpers::{
    SeedInvokeInput, check_phase_acceptance, increment_phase_counter, invoke_seeder_or_subject_seed,
};
use super::port_contract_phases::{
    MatchedNetworkStagePlanPair, PortPhaseContext, extract_reassembled_piece_bytes,
    invoke_verified_acquire,
};
use super::port_contract_synthesis::{
    build_contract_locator, encode_contract_seed_peers, synthesize_contract_target,
};

fn find_secondary_compatible_network_pair(
    admitted_plans: &[TransportStagePlanParams],
    primary: MatchedNetworkStagePlanPair,
) -> Option<MatchedNetworkStagePlanPair> {
    let primary_target = primary.seed_plan.target_form();
    let primary_role = primary_target.object_kind.merkle_object_role();
    for &seed_plan in admitted_plans {
        if seed_plan.operation_kind() != TransportOperationKind::StageVerifiedObjectForSeeding
            || seed_plan.target_form().object_kind.merkle_object_role() != primary_role
            || seed_plan.target_form().commitment_scheme_id != primary_target.commitment_scheme_id
            || seed_plan.target_form().geometry_form != primary_target.geometry_form
            || (seed_plan.target_form() == primary_target
                && seed_plan.locator_kind() == primary.seed_plan.locator_kind()
                && seed_plan.swarm_codec_kind() == primary.seed_plan.swarm_codec_kind())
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

fn verify_piece_buffers_equal_ct(
    left: &[ReassembledPieceByteBuffer],
    right: &[ReassembledPieceByteBuffer],
) -> bool {
    if left.len() != right.len() {
        return false;
    }
    for (buf_l, buf_r) in left.iter().zip(right.iter()) {
        if buf_l.len() != buf_r.len() || !bool::from(buf_l.as_slice().ct_eq(buf_r.as_slice())) {
            return false;
        }
    }
    true
}

pub(super) async fn verify_multi_homed_shared_object_transfer(
    ctx: &PortPhaseContext<'_>,
    primary: MatchedNetworkStagePlanPair,
) -> InternalPortContractCountReturn {
    let phase = TransportPortContractPhase::MultiHomedSharedObjectTransfer;
    let exec_scope = ctx.payload.execution_context.idempotency_key.scope_kind();
    check_phase_acceptance(
        &ctx.params.declaration,
        ctx.params.holder_scope.as_ref(),
        primary.seed_plan,
        exec_scope,
        phase,
    )?;
    check_phase_acceptance(
        &ctx.params.declaration,
        ctx.params.holder_scope.as_ref(),
        primary.acquire_plan,
        exec_scope,
        phase,
    )?;

    let mut verified_count: usize = 0;
    let p0 = PieceIndex::try_new(PieceIndexConstructorParams { index: 0 }).map_err(|err| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(TransportDeclarationError::PieceGeometry(err)),
        }
    })?;
    let p1 = PieceIndex::try_new(PieceIndexConstructorParams { index: 1 }).map_err(|err| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(TransportDeclarationError::PieceGeometry(err)),
        }
    })?;

    let target =
        synthesize_contract_target(primary.seed_plan.target_form(), 0xC1_u8, 0x44_u8, 2, phase)?;
    let loc_one = build_contract_locator(
        &target,
        primary.seed_plan.locator_kind(),
        primary.seed_plan.swarm_codec_kind(),
        0x21_u8,
        Some(String::from("https://multi-homed-one.example.org:8443")),
        phase,
    )?;
    let loc_two = build_contract_locator(
        &target,
        primary.seed_plan.locator_kind(),
        primary.seed_plan.swarm_codec_kind(),
        0x22_u8,
        Some(String::from("https://multi-homed-two.example.org:8443")),
        phase,
    )?;
    let seed_peers = encode_contract_seed_peers(
        &target,
        primary.seed_plan.peer_dial_policy(),
        primary.seed_plan.swarm_codec_kind(),
        &ctx.payload.seed_peer_endpoints,
    );
    let acq_peers = encode_contract_seed_peers(
        &target,
        primary.acquire_plan.peer_dial_policy(),
        primary.acquire_plan.swarm_codec_kind(),
        &ctx.payload.seed_peer_endpoints,
    );

    let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
        call_deps: &ctx.deps.call_deps,
        peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
        identifier: ctx.params.identifier,
        execution_context: ctx.payload.execution_context,
        seed_plan: primary.seed_plan,
        target: &target,
        locators: vec![loc_one.clone(), loc_two.clone()],
        selected_indices: None,
        payload_fill_seed: 0x48_u8,
        candidate_peers: seed_peers,
        phase,
    })
    .await?;

    let acq_req_one =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target: target.clone(),
            locators: vec![loc_one],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p0, p1],
            },
            candidate_peers: acq_peers.clone(),
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;
    let acq_req_two =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target: target.clone(),
            locators: vec![loc_two],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p0, p1],
            },
            candidate_peers: acq_peers,
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;

    let acq_one = invoke_verified_acquire(ctx, primary.acquire_plan, acq_req_one, phase).await?;
    let acq_two = invoke_verified_acquire(ctx, primary.acquire_plan, acq_req_two, phase).await?;

    let expected_root = target.decoded_root();
    for observed in [&acq_one, &acq_two] {
        let actual_root = observed.target().decoded_root();
        let roots_equal = actual_root.scheme_id() == expected_root.scheme_id()
            && bool::from(actual_root.as_bytes().ct_eq(expected_root.as_bytes()));
        if !roots_equal {
            return Err(TransportPortContractViolation::MultiHomedObjectDivergence {
                identifier: ctx.params.identifier,
                expected_root: Box::new(expected_root),
                actual_root: Box::new(actual_root),
            });
        }
    }
    let bytes_one = extract_reassembled_piece_bytes(&acq_one, phase)?;
    let bytes_two = extract_reassembled_piece_bytes(&acq_two, phase)?;
    if !verify_piece_buffers_equal_ct(&bytes_one, &bytes_two) {
        return Err(TransportPortContractViolation::MultiHomedObjectDivergence {
            identifier: ctx.params.identifier,
            expected_root: Box::new(expected_root),
            actual_root: Box::new(acq_two.target().decoded_root()),
        });
    }
    verified_count = increment_phase_counter(verified_count, phase)?;

    // Cross-protocol / cross-scope multi-homed shared object when a second compatible network form is admitted.
    if let Some(secondary) = find_secondary_compatible_network_pair(ctx.admitted_plans, primary) {
        let secondary_target = synthesize_contract_target(
            secondary.seed_plan.target_form(),
            0xC1_u8,
            0x44_u8,
            2,
            phase,
        )?;
        let secondary_loc = build_contract_locator(
            &secondary_target,
            secondary.seed_plan.locator_kind(),
            secondary.seed_plan.swarm_codec_kind(),
            0x29_u8,
            Some(String::from("https://multi-homed-cross.example.org:8443")),
            phase,
        )?;
        let sec_seed_peers = encode_contract_seed_peers(
            &secondary_target,
            secondary.seed_plan.peer_dial_policy(),
            secondary.seed_plan.swarm_codec_kind(),
            &ctx.payload.seed_peer_endpoints,
        );
        let sec_acq_peers = encode_contract_seed_peers(
            &secondary_target,
            secondary.acquire_plan.peer_dial_policy(),
            secondary.acquire_plan.swarm_codec_kind(),
            &ctx.payload.seed_peer_endpoints,
        );
        let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
            call_deps: &ctx.deps.call_deps,
            peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
            identifier: ctx.params.identifier,
            execution_context: ctx.payload.execution_context,
            seed_plan: secondary.seed_plan,
            target: &secondary_target,
            locators: vec![secondary_loc.clone()],
            selected_indices: Some(&[p0]),
            payload_fill_seed: 0x48_u8,
            candidate_peers: sec_seed_peers,
            phase,
        })
        .await?;

        let sec_acq_req =
            PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
                form: secondary.acquire_plan.expected_input_form(),
                target: secondary_target.clone(),
                locators: vec![secondary_loc],
                selection: PieceAcquisitionSelection::MissingPieces {
                    piece_indices: vec![p0, p1],
                },
                candidate_peers: sec_acq_peers,
            })
            .map_err(|error| {
                TransportPortContractViolation::PortOutputValidationFailed {
                    phase,
                    error: Box::new(error),
                }
            })?;
        let sec_acq =
            invoke_verified_acquire(ctx, secondary.acquire_plan, sec_acq_req, phase).await?;
        let sec_bytes = extract_reassembled_piece_bytes(&sec_acq, phase)?;
        if !verify_piece_buffers_equal_ct(&bytes_one, &sec_bytes) {
            return Err(TransportPortContractViolation::MultiHomedObjectDivergence {
                identifier: ctx.params.identifier,
                expected_root: Box::new(expected_root),
                actual_root: Box::new(sec_acq.target().decoded_root()),
            });
        }
        verified_count = increment_phase_counter(verified_count, phase)?;
    }

    // 0-byte EmptyObjectRootLeaf multi-homed verification (EC-02).
    let empty_target =
        synthesize_contract_target(primary.seed_plan.target_form(), 0xC2_u8, 0x45_u8, 0, phase)?;
    let empty_loc_a = build_contract_locator(
        &empty_target,
        primary.seed_plan.locator_kind(),
        primary.seed_plan.swarm_codec_kind(),
        0x31_u8,
        Some(String::from("https://empty-multi-a.example.org:8443")),
        phase,
    )?;
    let empty_loc_b = build_contract_locator(
        &empty_target,
        primary.seed_plan.locator_kind(),
        primary.seed_plan.swarm_codec_kind(),
        0x32_u8,
        Some(String::from("https://empty-multi-b.example.org:8443")),
        phase,
    )?;
    let empty_peers = encode_contract_seed_peers(
        &empty_target,
        primary.seed_plan.peer_dial_policy(),
        primary.seed_plan.swarm_codec_kind(),
        &ctx.payload.seed_peer_endpoints,
    );
    let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
        call_deps: &ctx.deps.call_deps,
        peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
        identifier: ctx.params.identifier,
        execution_context: ctx.payload.execution_context,
        seed_plan: primary.seed_plan,
        target: &empty_target,
        locators: vec![empty_loc_a, empty_loc_b.clone()],
        selected_indices: None,
        payload_fill_seed: 0x10_u8,
        candidate_peers: empty_peers.clone(),
        phase,
    })
    .await?;
    let empty_acq_req =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target: empty_target,
            locators: vec![empty_loc_b],
            selection: PieceAcquisitionSelection::EmptyObjectRootLeaf,
            candidate_peers: empty_peers,
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;
    let _ = invoke_verified_acquire(ctx, primary.acquire_plan, empty_acq_req, phase).await?;
    verified_count = increment_phase_counter(verified_count, phase)?;

    Ok(verified_count)
}
