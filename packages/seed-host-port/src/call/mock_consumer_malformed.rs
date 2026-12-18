//! Shrinking malformed product-encoding `ValueRefusal` and move-only single-use stage ticket recovery checks for [`super::run_seed_host_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES;
use protocol_products::merkle_commitment::CUSTODY_CHALLENGE_NONCE_BYTES;

use crate::declaration::{
    ObjectSeedingDirective, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParams, SeedHostDeclaration, SeedHostFinalityMode,
    SeedHostHoldingKind, SeedHostInput, SeedHostInputConstructorParams, SeedHostInputSlot,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParams, SeedHostSingleUseTicket,
    SeedHostSingleUseTicketConstructorParams, SeedHostSingleUseTicketPayload,
};
use crate::error::{SeedHostError, SeedHostMoveRecoveryParams, SeedHostSlotBoundary};
use crate::port::SeedHostPortReturn;

use super::interface::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, SeedHostContractCheckKind,
    SeedHostContractEntryMode, SeedHostContractError, SeedHostContractHarnessHandle,
    SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
};
use super::mock_consumer_bounds_and_malformed::verify_expected_value_refusal;
use super::mock_merkle_and_conformance::{derive_contract_stage_key, invoke_via_entry_mode};
use super::mock_producer_runner::{build_plan_for_operation, default_selection_for_declaration};
use super::mock_sample_reconstruction::{
    align_geometry_to_object_length, reconstruct_optional_nonce_ticket_pair,
    select_preferred_nonce_or_ticket_form,
};
use super::mock_samples::{
    PregeneratedMalformedBatch, PregeneratedProducerCase, pregenerate_malformed_batch,
};

pub(super) struct MalformedSuiteParams<'a> {
    pub(super) harness: &'a SeedHostContractHarnessHandle,
    pub(super) declaration: &'a SeedHostDeclaration,
    pub(super) entry_mode: SeedHostContractEntryMode,
    pub(super) sample: &'a PregeneratedProducerCase,
    pub(super) proptest_cases: u32,
    pub(super) deterministic_seed: [u8; 32],
    pub(super) only_slot: Option<SeedHostInputSlot>,
    pub(super) ticket_seed_override: Option<[u8; 32]>,
    pub(super) seq: &'a mut u64,
}

struct MalformedPinRefusalContext<'a> {
    harness: &'a SeedHostContractHarnessHandle,
    declaration: &'a SeedHostDeclaration,
    entry_mode: SeedHostContractEntryMode,
    holding_kind: SeedHostHoldingKind,
    pin_finality: SeedHostFinalityMode,
    seed: [u8; 32],
    seq: &'a mut u64,
}

async fn execute_pin_or_move_recovery_refusal(
    ctx: &mut MalformedPinRefusalContext<'_>,
    slot: SeedHostInputSlot,
    role: SeedHostObjectRole,
    pin_params: SeedHostPinCustodyRequestConstructorParams,
    expected_ticket: Option<SeedHostSingleUseTicket>,
) -> Result<(), SeedHostContractError> {
    let sel = default_selection_for_declaration(ctx.declaration);
    let outcome: SeedHostPortReturn = match SeedHostPinCustodyRequest::try_new(pin_params) {
        Err(move_err) => Err(SeedHostError::from_move_recovery(
            SeedHostMoveRecoveryParams {
                member_id: Some(ctx.declaration.member_id()),
                operation: Some(SeedHostOperationKind::PinCustody),
                slot: Some(SeedHostSlotBoundary::Input(slot)),
                error: move_err,
            },
        )),
        Ok(req) => match SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::PinCustody(req),
        }) {
            Err(move_err) => Err(SeedHostError::from_move_recovery(
                SeedHostMoveRecoveryParams {
                    member_id: Some(ctx.declaration.member_id()),
                    operation: Some(SeedHostOperationKind::PinCustody),
                    slot: Some(SeedHostSlotBoundary::Input(slot)),
                    error: move_err,
                },
            )),
            Ok(input) => {
                let member = ctx
                    .harness
                    .spawn_member(
                        SpawnHarnessMemberParams {
                            declaration: ctx.declaration.clone(),
                        },
                        SpawnHarnessMemberPayload,
                    )
                    .await?;
                let plan = build_plan_for_operation(
                    ctx.declaration,
                    &sel,
                    SeedHostOperationKind::PinCustody,
                    Some(role),
                    Some(ctx.holding_kind),
                    Some(ctx.pin_finality),
                )?;
                *ctx.seq = ctx.seq.saturating_add(1);
                let stage_key = derive_contract_stage_key(ctx.seed, *ctx.seq)?;
                invoke_via_entry_mode(
                    ctx.entry_mode,
                    ctx.declaration.member_id(),
                    &member,
                    plan,
                    stage_key,
                    SeedHostInvocationEnvelope::Fresh(input),
                )
                .await
            }
        },
    };
    verify_expected_value_refusal(
        ctx.entry_mode,
        SeedHostContractCheckKind::MalformedEncodingValueRefusal,
        SeedHostOperationKind::PinCustody,
        outcome,
        None,
        expected_ticket,
    )
}

pub(super) async fn run_malformed_encoding_suite(
    suite: MalformedSuiteParams<'_>,
) -> Result<u64, SeedHostContractError> {
    let harness = suite.harness;
    let declaration = suite.declaration;
    let entry_mode = suite.entry_mode;
    let sample = suite.sample;
    let proptest_cases = suite.proptest_cases;
    let deterministic_seed = suite.deterministic_seed;
    let only_slot = suite.only_slot;
    let ticket_seed_override = suite.ticket_seed_override;
    let seq = suite.seq;
    let mut verified = 0_u64;
    let scope = declaration.authority_scope();
    let ops = scope.admitted_operations();
    if !ops.contains(&SeedHostOperationKind::PinCustody) {
        return Ok(0);
    }
    let sel = default_selection_for_declaration(declaration);
    let batch_send: PregeneratedMalformedBatch =
        pregenerate_malformed_batch(declaration, proptest_cases, deterministic_seed);
    let batch_exp: PregeneratedMalformedBatch =
        pregenerate_malformed_batch(declaration, proptest_cases, deterministic_seed);

    let holding_kind = scope
        .admitted_holding_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostHoldingKind::Obligated);
    let pin_finality = declaration
        .finality()
        .admitted_custody_finality_modes()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostFinalityMode::Resumable);
    let nonce_form = select_preferred_nonce_or_ticket_form(declaration, true);
    let seed_for_index = |idx: usize| -> [u8; 32] {
        let seed_idx = idx.checked_rem(batch_send.ticket_seeds.len()).unwrap_or(0);
        ticket_seed_override.unwrap_or(batch_send.ticket_seeds[seed_idx])
    };

    let base_bytes = vec![0x4A_u8; sel.scheme_id.leaf_byte_length()];
    let total_len = u64::try_from(base_bytes.len()).unwrap_or(4_096);

    if scope
        .admitted_object_roles()
        .contains(&SeedHostObjectRole::Ciphertext)
    {
        let ct_fixture = harness
            .materialize_merkle_fixture(
                MaterializeMerkleFixtureParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    scheme_id: sel.scheme_id,
                    merkle_codec_kind: sel.merkle_codec,
                    challenged_leaf_index: 0,
                },
                MaterializeMerkleFixturePayload {
                    object_bytes: base_bytes.clone(),
                    challenge_nonce: [0x71_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                },
            )
            .await?;
        let gf = declaration
            .accepted_piece_geometry_forms()
            .iter()
            .next()
            .copied()
            .expect("ciphertext pin requires piece geometry form");
        let valid_geom = align_geometry_to_object_length(gf, None, total_len)?;

        let mut pin_ctx = MalformedPinRefusalContext {
            harness,
            declaration,
            entry_mode,
            holding_kind,
            pin_finality,
            seed: deterministic_seed,
            seq,
        };

        if only_slot.is_none_or(|s| s == SeedHostInputSlot::TargetRoot) {
            for (idx, bad_root) in batch_send
                .malformed_roots_ciphertext
                .into_iter()
                .enumerate()
            {
                let tickets =
                    reconstruct_optional_nonce_ticket_pair(nonce_form, seed_for_index(idx))?;
                let p = SeedHostPinCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: bad_root,
                    deployment_id: Some(sample.deployment_id.clone()),
                    parameter_set_digest: None,
                    piece_geometry: Some(valid_geom.clone()),
                    outboard: Some(ct_fixture.outboard.clone()),
                    verified_slices: ct_fixture.verified_slices.clone(),
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: Vec::new(),
                    single_use_ticket: tickets.submitted,
                };
                execute_pin_or_move_recovery_refusal(
                    &mut pin_ctx,
                    SeedHostInputSlot::TargetRoot,
                    SeedHostObjectRole::Ciphertext,
                    p,
                    tickets.expected,
                )
                .await?;
                verified = verified.saturating_add(1);
            }
        }

        if only_slot.is_none_or(|s| s == SeedHostInputSlot::DeploymentId) {
            for (idx, bad_dep) in batch_send.malformed_deployments.into_iter().enumerate() {
                let tickets =
                    reconstruct_optional_nonce_ticket_pair(nonce_form, seed_for_index(idx))?;
                let p = SeedHostPinCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: ct_fixture.target_root.clone(),
                    deployment_id: Some(bad_dep),
                    parameter_set_digest: None,
                    piece_geometry: Some(valid_geom.clone()),
                    outboard: Some(ct_fixture.outboard.clone()),
                    verified_slices: ct_fixture.verified_slices.clone(),
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: Vec::new(),
                    single_use_ticket: tickets.submitted,
                };
                execute_pin_or_move_recovery_refusal(
                    &mut pin_ctx,
                    SeedHostInputSlot::DeploymentId,
                    SeedHostObjectRole::Ciphertext,
                    p,
                    tickets.expected,
                )
                .await?;
                verified = verified.saturating_add(1);
            }
        }

        if only_slot.is_none_or(|s| s == SeedHostInputSlot::Locator) {
            for (idx, bad_loc) in batch_send
                .malformed_locators_ciphertext
                .into_iter()
                .enumerate()
            {
                let tickets =
                    reconstruct_optional_nonce_ticket_pair(nonce_form, seed_for_index(idx))?;
                let p = SeedHostPinCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: ct_fixture.target_root.clone(),
                    deployment_id: Some(sample.deployment_id.clone()),
                    parameter_set_digest: None,
                    piece_geometry: Some(valid_geom.clone()),
                    outboard: Some(ct_fixture.outboard.clone()),
                    verified_slices: ct_fixture.verified_slices.clone(),
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: vec![bad_loc],
                    single_use_ticket: tickets.submitted,
                };
                execute_pin_or_move_recovery_refusal(
                    &mut pin_ctx,
                    SeedHostInputSlot::Locator,
                    SeedHostObjectRole::Ciphertext,
                    p,
                    tickets.expected,
                )
                .await?;
                verified = verified.saturating_add(1);
            }
        }

        if only_slot.is_none_or(|s| s == SeedHostInputSlot::PieceGeometry) {
            for (idx, bad_geom) in batch_send.malformed_geometries.into_iter().enumerate() {
                let tickets =
                    reconstruct_optional_nonce_ticket_pair(nonce_form, seed_for_index(idx))?;
                let p = SeedHostPinCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: ct_fixture.target_root.clone(),
                    deployment_id: Some(sample.deployment_id.clone()),
                    parameter_set_digest: None,
                    piece_geometry: Some(bad_geom),
                    outboard: Some(ct_fixture.outboard.clone()),
                    verified_slices: ct_fixture.verified_slices.clone(),
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: Vec::new(),
                    single_use_ticket: tickets.submitted,
                };
                execute_pin_or_move_recovery_refusal(
                    &mut pin_ctx,
                    SeedHostInputSlot::PieceGeometry,
                    SeedHostObjectRole::Ciphertext,
                    p,
                    tickets.expected,
                )
                .await?;
                verified = verified.saturating_add(1);
            }
        }

        if only_slot.is_none_or(|s| s == SeedHostInputSlot::Outboard) {
            for (idx, bad_ob) in batch_send.malformed_outboards.into_iter().enumerate() {
                let tickets =
                    reconstruct_optional_nonce_ticket_pair(nonce_form, seed_for_index(idx))?;
                let p = SeedHostPinCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: ct_fixture.target_root.clone(),
                    deployment_id: Some(sample.deployment_id.clone()),
                    parameter_set_digest: None,
                    piece_geometry: Some(valid_geom.clone()),
                    outboard: Some(bad_ob),
                    verified_slices: Vec::new(),
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: Vec::new(),
                    single_use_ticket: tickets.submitted,
                };
                execute_pin_or_move_recovery_refusal(
                    &mut pin_ctx,
                    SeedHostInputSlot::Outboard,
                    SeedHostObjectRole::Ciphertext,
                    p,
                    tickets.expected,
                )
                .await?;
                verified = verified.saturating_add(1);
            }
        }

        if only_slot.is_none_or(|s| s == SeedHostInputSlot::VerifiedSlice) {
            for (idx, bad_sl) in batch_send.malformed_slices.into_iter().enumerate() {
                let tickets =
                    reconstruct_optional_nonce_ticket_pair(nonce_form, seed_for_index(idx))?;
                let p = SeedHostPinCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: ct_fixture.target_root.clone(),
                    deployment_id: Some(sample.deployment_id.clone()),
                    parameter_set_digest: None,
                    piece_geometry: Some(valid_geom.clone()),
                    outboard: None,
                    verified_slices: vec![bad_sl],
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: Vec::new(),
                    single_use_ticket: tickets.submitted,
                };
                execute_pin_or_move_recovery_refusal(
                    &mut pin_ctx,
                    SeedHostInputSlot::VerifiedSlice,
                    SeedHostObjectRole::Ciphertext,
                    p,
                    tickets.expected,
                )
                .await?;
                verified = verified.saturating_add(1);
            }
        }

        let dep_ticket_admitted = declaration
            .admitted_single_use_ticket_forms()
            .iter()
            .any(|f| {
                f.public_material_kind() == Some(PublicSingleUseMaterialKind::DeploymentId)
                    && f.declared_byte_length() == VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES
            });
        if dep_ticket_admitted && only_slot.is_none_or(|s| s == SeedHostInputSlot::SingleUseTicket)
        {
            for (bad_su_send, bad_su_exp) in batch_send
                .malformed_single_use_deployments
                .into_iter()
                .zip(batch_exp.malformed_single_use_deployments)
            {
                let Ok(t_send) =
                    SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
                        payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(bad_su_send),
                    })
                else {
                    continue;
                };
                let t_exp =
                    SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
                        payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(bad_su_exp),
                    })
                    .expect("deterministic twin single-use ticket matches");
                let p = SeedHostPinCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: ct_fixture.target_root.clone(),
                    deployment_id: None,
                    parameter_set_digest: None,
                    piece_geometry: Some(valid_geom.clone()),
                    outboard: Some(ct_fixture.outboard.clone()),
                    verified_slices: ct_fixture.verified_slices.clone(),
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: Vec::new(),
                    single_use_ticket: Some(t_send),
                };
                execute_pin_or_move_recovery_refusal(
                    &mut pin_ctx,
                    SeedHostInputSlot::SingleUseTicket,
                    SeedHostObjectRole::Ciphertext,
                    p,
                    Some(t_exp),
                )
                .await?;
                verified = verified.saturating_add(1);
            }
        }

        if ops.contains(&SeedHostOperationKind::ChallengeCustody)
            && only_slot.is_none_or(|s| s == SeedHostInputSlot::ChallengeRequest)
        {
            let chal_plan = build_plan_for_operation(
                declaration,
                &sel,
                SeedHostOperationKind::ChallengeCustody,
                Some(SeedHostObjectRole::Ciphertext),
                None,
                None,
            )?;
            for bad_chal in batch_send.malformed_challenges {
                let Ok(req) = SeedHostChallengeCustodyRequest::try_new(
                    SeedHostChallengeCustodyRequestConstructorParams {
                        object_role: SeedHostObjectRole::Ciphertext,
                        target_root: ct_fixture.target_root.clone(),
                        challenge_request: bad_chal,
                        locators: Vec::new(),
                    },
                ) else {
                    continue;
                };
                let input = SeedHostInput::try_new(SeedHostInputConstructorParams {
                    payload: SeedHostOperationPayload::ChallengeCustody(req),
                })
                .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
                let member = harness
                    .spawn_member(
                        SpawnHarnessMemberParams {
                            declaration: declaration.clone(),
                        },
                        SpawnHarnessMemberPayload,
                    )
                    .await?;
                *seq = seq.saturating_add(1);
                let stage_key = derive_contract_stage_key(deterministic_seed, *seq)?;
                let res = invoke_via_entry_mode(
                    entry_mode,
                    declaration.member_id(),
                    &member,
                    chal_plan,
                    stage_key,
                    SeedHostInvocationEnvelope::Fresh(input),
                )
                .await;
                verify_expected_value_refusal(
                    entry_mode,
                    SeedHostContractCheckKind::MalformedEncodingValueRefusal,
                    SeedHostOperationKind::ChallengeCustody,
                    res,
                    None,
                    None,
                )?;
                verified = verified.saturating_add(1);
            }
        }
    }

    if scope
        .admitted_object_roles()
        .contains(&SeedHostObjectRole::Sidecar)
        && only_slot.is_none_or(|s| s == SeedHostInputSlot::ParameterSetDigest)
    {
        let sc_fixture = harness
            .materialize_merkle_fixture(
                MaterializeMerkleFixtureParams {
                    object_role: SeedHostObjectRole::Sidecar,
                    scheme_id: sel.scheme_id,
                    merkle_codec_kind: sel.merkle_codec,
                    challenged_leaf_index: 0,
                },
                MaterializeMerkleFixturePayload {
                    object_bytes: base_bytes,
                    challenge_nonce: [0x72_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                },
            )
            .await?;
        let mut sc_pin_ctx = MalformedPinRefusalContext {
            harness,
            declaration,
            entry_mode,
            holding_kind,
            pin_finality,
            seed: deterministic_seed,
            seq,
        };
        for (idx, bad_psd) in batch_send
            .malformed_parameter_digests
            .into_iter()
            .enumerate()
        {
            let tickets = reconstruct_optional_nonce_ticket_pair(nonce_form, seed_for_index(idx))?;
            let p = SeedHostPinCustodyRequestConstructorParams {
                object_role: SeedHostObjectRole::Sidecar,
                target_root: sc_fixture.target_root.clone(),
                deployment_id: Some(sample.deployment_id.clone()),
                parameter_set_digest: Some(bad_psd),
                piece_geometry: None,
                outboard: Some(sc_fixture.outboard.clone()),
                verified_slices: sc_fixture.verified_slices.clone(),
                holding_kind,
                seeding_directive: ObjectSeedingDirective::Seed,
                locators: Vec::new(),
                single_use_ticket: tickets.submitted,
            };
            execute_pin_or_move_recovery_refusal(
                &mut sc_pin_ctx,
                SeedHostInputSlot::ParameterSetDigest,
                SeedHostObjectRole::Sidecar,
                p,
                tickets.expected,
            )
            .await?;
            verified = verified.saturating_add(1);
        }
    }

    let _ = batch_send.malformed_roots_sidecar;
    let _ = batch_send.malformed_locators_root_only;
    let _ = batch_send.malformed_locators_sidecar;
    let _ = batch_exp.malformed_roots_ciphertext;
    Ok(verified)
}
