//! Unaccepted closed form-descriptor and out-of-scope authority refusal checks for [`super::run_seed_host_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    ObjectSeedingDirective, SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams,
    SeedHostDeclaration, SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostInput, SeedHostInputConstructorParams, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParams, SeedHostPlanParams,
    SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, VoluntaryHoldingPolicy,
};

use super::interface::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, SeedHostContractCheckKind,
    SeedHostContractEntryMode, SeedHostContractError, SeedHostContractHarnessHandle,
    SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
};
use super::mock_consumer_bounds_and_malformed::verify_expected_value_refusal;
use super::mock_merkle_and_conformance::{derive_contract_stage_key, invoke_via_entry_mode};
use super::mock_producer_runner::{
    AcceptedStageSelection, build_plan_for_operation, build_valid_pin_input_from_sample,
    default_selection_for_declaration,
};
use super::mock_sample_reconstruction::{
    align_geometry_to_object_length, reconstruct_optional_nonce_ticket_pair,
    reconstruct_ticket_from_form_and_seed, select_preferred_nonce_or_ticket_form,
};
use super::mock_samples::PregeneratedProducerCase;

const fn opposite_merkle_codec(codec: MerkleCodecKind) -> MerkleCodecKind {
    match codec {
        MerkleCodecKind::FieldFrame => MerkleCodecKind::EvmAbi,
        MerkleCodecKind::EvmAbi => MerkleCodecKind::FieldFrame,
    }
}

pub(super) async fn run_unaccepted_descriptor_and_scope_checks(
    harness: &SeedHostContractHarnessHandle,
    declaration: &SeedHostDeclaration,
    entry_mode: SeedHostContractEntryMode,
    sample: &PregeneratedProducerCase,
    ticket_seed: [u8; 32],
    seed: [u8; 32],
    seq: &mut u64,
) -> Result<u64, SeedHostContractError> {
    let mut verified = 0_u64;
    let sel = default_selection_for_declaration(declaration);
    let scope = declaration.authority_scope();
    let ops = scope.admitted_operations();
    if !ops.contains(&SeedHostOperationKind::PinCustody) {
        return Ok(0);
    }

    let role = scope
        .admitted_object_roles()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    let hk = scope
        .admitted_holding_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostHoldingKind::Obligated);
    let fin = declaration
        .finality()
        .admitted_custody_finality_modes()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostFinalityMode::Resumable);
    let leaf_bytes = sel.scheme_id.leaf_byte_length();
    let obj_bytes = vec![0x5E_u8; leaf_bytes];
    let fixture = harness
        .materialize_merkle_fixture(
            MaterializeMerkleFixtureParams {
                object_role: role,
                scheme_id: sel.scheme_id,
                merkle_codec_kind: sel.merkle_codec,
                challenged_leaf_index: 0,
            },
            MaterializeMerkleFixturePayload {
                object_bytes: obj_bytes.clone(),
                challenge_nonce: [0x91_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
            },
        )
        .await?;
    let base_sample = PregeneratedProducerCase {
        deployment_id: sample.deployment_id.clone(),
        parameter_set_digest: sample.parameter_set_digest.clone(),
        object_bytes: obj_bytes,
        challenge_nonce: [0x91_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        geometry_template: sample.geometry_template.clone(),
        locator_template: sample.locator_template.clone(),
        ticket_seed,
    };
    let nonce_form = select_preferred_nonce_or_ticket_form(declaration, true);

    let mismatched_codec = opposite_merkle_codec(sel.merkle_codec);
    let mismatched_root_form = match role {
        SeedHostObjectRole::Ciphertext => MerkleRootForm::Ciphertext {
            scheme_id: sel.scheme_id,
            codec_kind: mismatched_codec,
        },
        SeedHostObjectRole::Sidecar => MerkleRootForm::Sidecar {
            scheme_id: sel.scheme_id,
            codec_kind: mismatched_codec,
        },
    };
    let mismatched_root_view = match role {
        SeedHostObjectRole::Ciphertext => MerkleRootView::Ciphertext {
            scheme_id: sel.scheme_id,
            root: fixture.root,
        },
        SeedHostObjectRole::Sidecar => MerkleRootView::Sidecar {
            scheme_id: sel.scheme_id,
            root: fixture.root,
        },
    };
    let mismatched_target_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: mismatched_root_form,
        view: mismatched_root_view,
    })
    .map_err(|e| {
        SeedHostContractError::Boundary(crate::error::SeedHostBoundaryError::MerkleCommitment(e))
    })?;
    let geom = if role == SeedHostObjectRole::Ciphertext {
        let gf = declaration
            .accepted_piece_geometry_forms()
            .iter()
            .next()
            .copied()
            .expect("ciphertext pin requires piece geometry form");
        Some(align_geometry_to_object_length(
            gf,
            None,
            u64::try_from(leaf_bytes).unwrap_or(4_096),
        )?)
    } else {
        None
    };
    let psd = if role == SeedHostObjectRole::Sidecar {
        Some(sample.parameter_set_digest.clone())
    } else {
        None
    };
    let ticket_pair = reconstruct_optional_nonce_ticket_pair(nonce_form, ticket_seed)?;
    let codec_mismatch_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::PinCustody(
            SeedHostPinCustodyRequest::try_new(SeedHostPinCustodyRequestConstructorParams {
                object_role: role,
                target_root: mismatched_target_root,
                deployment_id: Some(sample.deployment_id.clone()),
                parameter_set_digest: psd.clone(),
                piece_geometry: geom.clone(),
                outboard: Some(fixture.outboard.clone()),
                verified_slices: fixture.verified_slices.clone(),
                holding_kind: hk,
                seeding_directive: ObjectSeedingDirective::Seed,
                locators: Vec::new(),
                single_use_ticket: ticket_pair.submitted,
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?,
        ),
    })
    .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
    let base_plan = build_plan_for_operation(
        declaration,
        &sel,
        SeedHostOperationKind::PinCustody,
        Some(role),
        Some(hk),
        Some(fin),
    )?;
    let member = harness
        .spawn_member(
            SpawnHarnessMemberParams {
                declaration: declaration.clone(),
            },
            SpawnHarnessMemberPayload,
        )
        .await?;
    *seq = seq.saturating_add(1);
    let k_mm = derive_contract_stage_key(seed, *seq)?;
    let mm_res = invoke_via_entry_mode(
        entry_mode,
        declaration.member_id(),
        &member,
        base_plan,
        k_mm,
        SeedHostInvocationEnvelope::Fresh(codec_mismatch_input),
    )
    .await;
    verify_expected_value_refusal(
        entry_mode,
        SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused,
        SeedHostOperationKind::PinCustody,
        mm_res,
        None,
        ticket_pair.expected,
    )?;
    verified = verified.saturating_add(1);

    let unadmitted_nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 48,
    };
    if !declaration
        .admitted_single_use_ticket_forms()
        .contains(&unadmitted_nonce_form)
    {
        let u_send = reconstruct_ticket_from_form_and_seed(unadmitted_nonce_form, ticket_seed)?;
        let u_exp = reconstruct_ticket_from_form_and_seed(unadmitted_nonce_form, ticket_seed)?;
        let unadm_ticket_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::PinCustody(
                SeedHostPinCustodyRequest::try_new(SeedHostPinCustodyRequestConstructorParams {
                    object_role: role,
                    target_root: fixture.target_root.clone(),
                    deployment_id: Some(sample.deployment_id.clone()),
                    parameter_set_digest: psd.clone(),
                    piece_geometry: geom.clone(),
                    outboard: Some(fixture.outboard.clone()),
                    verified_slices: fixture.verified_slices.clone(),
                    holding_kind: hk,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: Vec::new(),
                    single_use_ticket: Some(u_send),
                })
                .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?,
            ),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        *seq = seq.saturating_add(1);
        let k_ut = derive_contract_stage_key(seed, *seq)?;
        let ut_res = invoke_via_entry_mode(
            entry_mode,
            declaration.member_id(),
            &member,
            base_plan,
            k_ut,
            SeedHostInvocationEnvelope::Fresh(unadm_ticket_input),
        )
        .await;
        verify_expected_value_refusal(
            entry_mode,
            SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused,
            SeedHostOperationKind::PinCustody,
            ut_res,
            None,
            Some(u_exp),
        )?;
        verified = verified.saturating_add(1);
    }

    if scope.max_capacity_quota().mode() == SeedHostQuotaMode::BoundedBytes {
        let unbounded = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
            mode: SeedHostQuotaMode::Unbounded,
            max_bytes: None,
        })
        .map_err(SeedHostContractError::Declaration)?;
        let escape_plan = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
            operation: SeedHostOperationKind::PinCustody,
            object_role: Some(role),
            commitment_scheme_id: sel.scheme_id,
            merkle_codec_kind: sel.merkle_codec,
            swarm_codec_kind: sel.swarm_codec,
            emitted_locator_kind: sel.locator_kind,
            holding_kind: Some(hk),
            voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
            capacity_quota: unbounded,
            eviction_policy: SeedHostEvictionPolicy::RefuseOverQuota,
            requested_finality: Some(fin),
            admits_crash_repetition: sel.admits_crash_repetition,
        })
        .map_err(SeedHostContractError::Declaration)?;
        let esc_ticket_form =
            select_preferred_nonce_or_ticket_form(declaration, role == SeedHostObjectRole::Sidecar);
        let t_opt = esc_ticket_form.map(|_| ticket_seed);
        let exp_t = match esc_ticket_form {
            Some(tf) => Some(reconstruct_ticket_from_form_and_seed(tf, ticket_seed)?),
            None => None,
        };
        let esc_input = build_valid_pin_input_from_sample(
            declaration,
            &sel,
            role,
            hk,
            &fixture,
            &base_sample,
            t_opt,
        )?;
        *seq = seq.saturating_add(1);
        let k_esc = derive_contract_stage_key(seed, *seq)?;
        let esc_res = invoke_via_entry_mode(
            entry_mode,
            declaration.member_id(),
            &member,
            escape_plan,
            k_esc,
            SeedHostInvocationEnvelope::Fresh(esc_input),
        )
        .await;
        verify_expected_value_refusal(
            entry_mode,
            SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused,
            SeedHostOperationKind::PinCustody,
            esc_res,
            None,
            exp_t,
        )?;
        verified = verified.saturating_add(1);
    }

    for candidate_swarm in SwarmCodecKind::ALL {
        if !declaration
            .accepted_swarm_codecs()
            .contains(&candidate_swarm)
        {
            let unacc_sel = AcceptedStageSelection {
                scheme_id: sel.scheme_id,
                merkle_codec: sel.merkle_codec,
                swarm_codec: candidate_swarm,
                locator_kind: sel.locator_kind,
                admits_crash_repetition: sel.admits_crash_repetition,
            };
            let unacc_plan = build_plan_for_operation(
                declaration,
                &unacc_sel,
                SeedHostOperationKind::PinCustody,
                Some(role),
                Some(hk),
                Some(fin),
            )?;
            let unacc_input = build_valid_pin_input_from_sample(
                declaration,
                &unacc_sel,
                role,
                hk,
                &fixture,
                &base_sample,
                None,
            )?;
            *seq = seq.saturating_add(1);
            let k_sw = derive_contract_stage_key(seed, *seq)?;
            let sw_res = invoke_via_entry_mode(
                entry_mode,
                declaration.member_id(),
                &member,
                unacc_plan,
                k_sw,
                SeedHostInvocationEnvelope::Fresh(unacc_input),
            )
            .await;
            verify_expected_value_refusal(
                entry_mode,
                SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused,
                SeedHostOperationKind::PinCustody,
                sw_res,
                None,
                None,
            )?;
            verified = verified.saturating_add(1);
        }
    }

    for candidate_loc in SwarmLocatorKind::ALL {
        if !declaration
            .accepted_locator_kinds()
            .contains(&candidate_loc)
        {
            let unacc_sel = AcceptedStageSelection {
                scheme_id: sel.scheme_id,
                merkle_codec: sel.merkle_codec,
                swarm_codec: sel.swarm_codec,
                locator_kind: candidate_loc,
                admits_crash_repetition: sel.admits_crash_repetition,
            };
            let unacc_plan = build_plan_for_operation(
                declaration,
                &unacc_sel,
                SeedHostOperationKind::PinCustody,
                Some(role),
                Some(hk),
                Some(fin),
            )?;
            let unacc_input = build_valid_pin_input_from_sample(
                declaration,
                &unacc_sel,
                role,
                hk,
                &fixture,
                &base_sample,
                None,
            )?;
            *seq = seq.saturating_add(1);
            let k_lk = derive_contract_stage_key(seed, *seq)?;
            let lk_res = invoke_via_entry_mode(
                entry_mode,
                declaration.member_id(),
                &member,
                unacc_plan,
                k_lk,
                SeedHostInvocationEnvelope::Fresh(unacc_input),
            )
            .await;
            verify_expected_value_refusal(
                entry_mode,
                SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused,
                SeedHostOperationKind::PinCustody,
                lk_res,
                None,
                None,
            )?;
            verified = verified.saturating_add(1);
        }
    }

    if role == SeedHostObjectRole::Ciphertext {
        for candidate_gf in PieceGeometryForm::ALL {
            if !declaration
                .accepted_piece_geometry_forms()
                .contains(&candidate_gf)
            {
                let unacc_geom = align_geometry_to_object_length(
                    candidate_gf,
                    None,
                    u64::try_from(leaf_bytes).unwrap_or(4_096),
                )?;
                let unacc_gf_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
                    payload: SeedHostOperationPayload::PinCustody(
                        SeedHostPinCustodyRequest::try_new(
                            SeedHostPinCustodyRequestConstructorParams {
                                object_role: SeedHostObjectRole::Ciphertext,
                                target_root: fixture.target_root.clone(),
                                deployment_id: Some(sample.deployment_id.clone()),
                                parameter_set_digest: None,
                                piece_geometry: Some(unacc_geom),
                                outboard: Some(fixture.outboard.clone()),
                                verified_slices: fixture.verified_slices.clone(),
                                holding_kind: hk,
                                seeding_directive: ObjectSeedingDirective::Seed,
                                locators: Vec::new(),
                                single_use_ticket: None,
                            },
                        )
                        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?,
                    ),
                })
                .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
                *seq = seq.saturating_add(1);
                let k_gf = derive_contract_stage_key(seed, *seq)?;
                let gf_res = invoke_via_entry_mode(
                    entry_mode,
                    declaration.member_id(),
                    &member,
                    base_plan,
                    k_gf,
                    SeedHostInvocationEnvelope::Fresh(unacc_gf_input),
                )
                .await;
                verify_expected_value_refusal(
                    entry_mode,
                    SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused,
                    SeedHostOperationKind::PinCustody,
                    gf_res,
                    None,
                    None,
                )?;
                verified = verified.saturating_add(1);
                break;
            }
        }
    }

    Ok(verified)
}
