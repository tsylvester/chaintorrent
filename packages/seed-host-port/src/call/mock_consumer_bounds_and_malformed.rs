//! Declared quota, locator, slice, and challenge-leaf bound-edge checks plus shrinking malformed-encoding `ValueRefusal` and single-use ticket move-recovery checks for [`super::run_seed_host_consumer_contract`].

#![allow(clippy::expect_used)]

use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MAGNET_BTIH_PREFIX, MerkleStreamLocatorView,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use crate::declaration::{
    MAX_OBJECT_SWARM_LOCATORS, MAX_PIN_VERIFIED_SLICES, ObjectSeedingDirective,
    SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParams, SeedHostDeclaration, SeedHostEvictionPolicy,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostInput, SeedHostInputConstructorParams,
    SeedHostInputSlot, SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParams, SeedHostPlanParams,
    SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, SeedHostSingleUseTicket,
    VoluntaryHoldingPolicy,
};
use crate::error::{
    SeedHostDisposition, SeedHostError, SeedHostMoveRecoveryParams, SeedHostRefusalDetail,
    SeedHostSlotBoundary,
};
use crate::port::SeedHostPortReturn;

use super::interface::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, SeedHostContractCheckKind,
    SeedHostContractEntryMode, SeedHostContractError, SeedHostContractHarnessHandle,
    SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
};
use super::mock_merkle_and_conformance::{derive_contract_stage_key, invoke_via_entry_mode};
use super::mock_producer_runner::{
    AcceptedInvocationContext, AcceptedStageSelection, build_plan_for_operation,
    default_selection_for_declaration, execute_accepted_fresh_stage,
};
use super::mock_sample_reconstruction::{
    align_geometry_to_object_length, reconstruct_optional_nonce_ticket_pair,
    select_preferred_nonce_or_ticket_form,
};
use super::mock_samples::{PregeneratedProducerCase, select_swarm_locator_form};

pub(super) fn verify_expected_value_refusal(
    entry_mode: SeedHostContractEntryMode,
    check_kind: SeedHostContractCheckKind,
    operation: SeedHostOperationKind,
    outcome: SeedHostPortReturn,
    expected_refusal_detail: Option<&SeedHostRefusalDetail>,
    expected_ticket: Option<SeedHostSingleUseTicket>,
) -> Result<(), SeedHostContractError> {
    let err = match outcome {
        Ok(_) => {
            return Err(SeedHostContractError::ExpectedValueRefusalMissing {
                entry_mode,
                check_kind,
                operation,
                detail: String::from("member accepted input requiring ValueRefusal"),
            });
        }
        Err(e) => e,
    };
    if err.disposition() != SeedHostDisposition::ValueRefusal {
        return Err(SeedHostContractError::UnexpectedErrorDisposition {
            entry_mode,
            check_kind,
            operation,
            expected_disposition: SeedHostDisposition::ValueRefusal,
            actual_disposition: err.disposition(),
        });
    }
    if let Some(exp_detail) = expected_refusal_detail
        && err.refusal_detail() != Some(exp_detail)
    {
        return Err(SeedHostContractError::UnexpectedRefusalDetail {
            entry_mode,
            check_kind,
            operation,
            actual_refusal_detail: err.refusal_detail().cloned().map(Box::new),
            detail: String::from("refusal_detail disagreed with expected family refusal detail"),
        });
    }
    if let Some(exp_ticket) = expected_ticket {
        let expected_form = exp_ticket.single_use_form_descriptor();
        let recovered = err.into_unconsumed_single_use_ticket();
        if recovered.as_ref() != Some(&exp_ticket) {
            return Err(SeedHostContractError::SingleUseTicketNotRecovered {
                entry_mode,
                check_kind,
                operation,
                expected_ticket_form: expected_form,
                recovered_ticket_form: recovered
                    .as_ref()
                    .map(SeedHostSingleUseTicket::single_use_form_descriptor),
            });
        }
    }
    Ok(())
}

fn build_synthetic_locator(
    sel: &AcceptedStageSelection,
    target: SwarmLocatorTargetView,
    index: usize,
) -> Result<SwarmLocatorProduct, SeedHostContractError> {
    let form = select_swarm_locator_form(
        sel.locator_kind,
        target.scope(),
        sel.scheme_id,
        sel.swarm_codec,
    );
    let addressing = match sel.locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let mut btih = [0x21_u8; BTIH_V1_BYTE_LENGTH];
            let rem = index.checked_rem(250).unwrap_or(0).saturating_add(1);
            btih[0] = u8::try_from(rem).unwrap_or(1_u8);
            let mut magnet_uri = String::from(MAGNET_BTIH_PREFIX);
            for byte in btih {
                magnet_uri.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
                magnet_uri.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0'));
            }
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView { btih, magnet_uri })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            })
        }
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView { target, addressing },
    })
    .map_err(|e| {
        SeedHostContractError::Boundary(crate::error::SeedHostBoundaryError::SwarmLocators(e))
    })
}

pub(super) async fn run_declared_bound_edge_checks(
    harness: &SeedHostContractHarnessHandle,
    declaration: &SeedHostDeclaration,
    entry_mode: SeedHostContractEntryMode,
    sample: &PregeneratedProducerCase,
    ticket_seed: [u8; 32],
    seed: [u8; 32],
    seq: &mut u64,
) -> Result<u64, SeedHostContractError> {
    let mut verified = 0_u64;
    let scope = declaration.authority_scope();
    let ops = scope.admitted_operations();
    if !ops.contains(&SeedHostOperationKind::PinCustody) {
        return Ok(0);
    }
    let sel = default_selection_for_declaration(declaration);
    let role = scope
        .admitted_object_roles()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    let holding_kind = scope
        .admitted_holding_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostHoldingKind::Obligated);
    let pin_finality = if declaration
        .finality()
        .admitted_custody_finality_modes()
        .contains(&SeedHostFinalityMode::Resumable)
    {
        SeedHostFinalityMode::Resumable
    } else {
        SeedHostFinalityMode::Compensable
    };
    let nonce_ticket_form = select_preferred_nonce_or_ticket_form(declaration, true);

    // 1. Quota bound edge: exact quota accepted, 1 byte below quota refused with ValueRefusal + ticket recovery.
    let leaf_bytes = sel.scheme_id.leaf_byte_length();
    let two_leaf_bytes = vec![0x52_u8; leaf_bytes.saturating_mul(2)];
    let exact_bytes = u64::try_from(two_leaf_bytes.len()).unwrap_or(8_192_u64);
    let exact_quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
        mode: SeedHostQuotaMode::BoundedBytes,
        max_bytes: Some(exact_bytes),
    })
    .map_err(SeedHostContractError::Declaration)?;
    if exact_quota.fits_within(scope.max_capacity_quota()) {
        let fixture = harness
            .materialize_merkle_fixture(
                MaterializeMerkleFixtureParams {
                    object_role: role,
                    scheme_id: sel.scheme_id,
                    merkle_codec_kind: sel.merkle_codec,
                    challenged_leaf_index: 1,
                },
                MaterializeMerkleFixturePayload {
                    object_bytes: two_leaf_bytes.clone(),
                    challenge_nonce: [0x61_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                },
            )
            .await?;
        let geom = if role == SeedHostObjectRole::Ciphertext {
            let gf = declaration
                .accepted_piece_geometry_forms()
                .iter()
                .next()
                .copied()
                .expect("ciphertext pin requires piece geometry form");
            Some(align_geometry_to_object_length(gf, None, exact_bytes)?)
        } else {
            None
        };
        let psd = if role == SeedHostObjectRole::Sidecar {
            Some(sample.parameter_set_digest.clone())
        } else {
            None
        };

        let make_pin_params =
            |locs: Vec<SwarmLocatorProduct>,
             slices: Vec<protocol_products::merkle_commitment::MerkleVerifiedSliceProduct>,
             ticket: Option<SeedHostSingleUseTicket>| {
                SeedHostPinCustodyRequestConstructorParams {
                    object_role: role,
                    target_root: fixture.target_root.clone(),
                    deployment_id: Some(sample.deployment_id.clone()),
                    parameter_set_digest: psd.clone(),
                    piece_geometry: geom.clone(),
                    outboard: Some(fixture.outboard.clone()),
                    verified_slices: slices,
                    holding_kind,
                    seeding_directive: ObjectSeedingDirective::Seed,
                    locators: locs,
                    single_use_ticket: ticket,
                }
            };
        let make_quota_plan = |quota: SeedHostCapacityQuota| {
            SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
                operation: SeedHostOperationKind::PinCustody,
                object_role: Some(role),
                commitment_scheme_id: sel.scheme_id,
                merkle_codec_kind: sel.merkle_codec,
                swarm_codec_kind: sel.swarm_codec,
                emitted_locator_kind: sel.locator_kind,
                holding_kind: Some(holding_kind),
                voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
                capacity_quota: quota,
                eviction_policy: SeedHostEvictionPolicy::RefuseOverQuota,
                requested_finality: Some(pin_finality),
                admits_crash_repetition: sel.admits_crash_repetition,
            })
            .map_err(SeedHostContractError::Declaration)
        };
        let at_bound_member = harness
            .spawn_member(
                SpawnHarnessMemberParams {
                    declaration: declaration.clone(),
                },
                SpawnHarnessMemberPayload,
            )
            .await?;
        let at_bound_plan = make_quota_plan(exact_quota)?;
        let at_bound_req = SeedHostPinCustodyRequest::try_new(make_pin_params(
            Vec::new(),
            fixture.verified_slices.clone(),
            None,
        ))
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let at_bound_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::PinCustody(at_bound_req),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut at_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
            declaration,
            member: &at_bound_member,
            plan_params: at_bound_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut at_ctx, at_bound_input, None).await?;
        verified = verified.saturating_add(1);

        // 4. Challenge-leaf bound edge on the 2-leaf pinned holding: leaf 1 (total_leaf_count - 1) succeeds, leaf 2 (total_leaf_count) fails closed!
        if ops.contains(&SeedHostOperationKind::ChallengeCustody)
            && pin_finality == SeedHostFinalityMode::Resumable
        {
            let chal_plan = build_plan_for_operation(
                declaration,
                &sel,
                SeedHostOperationKind::ChallengeCustody,
                Some(role),
                None,
                None,
            )?;
            let chal_ok_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
                payload: SeedHostOperationPayload::ChallengeCustody(
                    SeedHostChallengeCustodyRequest::try_new(
                        SeedHostChallengeCustodyRequestConstructorParams {
                            object_role: role,
                            target_root: fixture.target_root.clone(),
                            challenge_request: fixture.challenge_request.clone(),
                            locators: Vec::new(),
                        },
                    )
                    .map_err(SeedHostContractError::Declaration)?,
                ),
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
            let mut chal_ctx = AcceptedInvocationContext {
                entry_mode,
                check_kind: SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
                declaration,
                member: &at_bound_member,
                plan_params: chal_plan,
                seed,
                seq,
            };
            let _ = execute_accepted_fresh_stage(
                &mut chal_ctx,
                chal_ok_input,
                Some(&fixture.challenge_request),
            )
            .await?;

            // Out-of-bounds leaf index 2 on 3-leaf challenge targeting the 2-leaf pinned holding fails closed via live port ValueRefusal.
            let oob_challenge = MerkleCustodyChallengeProduct::try_new(
                MerkleCustodyChallengeProductConstructorParams {
                    form: MerkleCustodyChallengeForm::Request {
                        scheme_id: sel.scheme_id,
                        codec_kind: sel.merkle_codec,
                    },
                    view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                        scheme_id: sel.scheme_id,
                        challenge_nonce: [0x62_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                        target_root: fixture.root,
                        total_byte_length: exact_bytes
                            .saturating_add(u64::try_from(leaf_bytes).unwrap_or(1024)),
                        challenged_leaf_index: 2,
                        expected_leaf_byte_length: u32::try_from(leaf_bytes).unwrap_or(1024),
                    }),
                },
            )
            .map_err(|e| {
                SeedHostContractError::Boundary(
                    crate::error::SeedHostBoundaryError::MerkleCommitment(e),
                )
            })?;
            let chal_oob_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
                payload: SeedHostOperationPayload::ChallengeCustody(
                    SeedHostChallengeCustodyRequest::try_new(
                        SeedHostChallengeCustodyRequestConstructorParams {
                            object_role: role,
                            target_root: fixture.target_root.clone(),
                            challenge_request: oob_challenge,
                            locators: Vec::new(),
                        },
                    )
                    .map_err(SeedHostContractError::Declaration)?,
                ),
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
            *seq = seq.saturating_add(1);
            let oob_key = derive_contract_stage_key(seed, *seq)?;
            let oob_res = invoke_via_entry_mode(
                entry_mode,
                declaration.member_id(),
                &at_bound_member,
                chal_plan,
                oob_key,
                SeedHostInvocationEnvelope::Fresh(chal_oob_input),
            )
            .await;
            verify_expected_value_refusal(
                entry_mode,
                SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
                SeedHostOperationKind::ChallengeCustody,
                oob_res,
                None,
                None,
            )?;
            verified = verified.saturating_add(2);
        }

        // Just outside quota bound (exact_bytes - 1) refused with ValueRefusal + single-use ticket recovery.
        let sub_quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
            mode: SeedHostQuotaMode::BoundedBytes,
            max_bytes: Some(exact_bytes.saturating_sub(1).max(1)),
        })
        .map_err(SeedHostContractError::Declaration)?;
        let over_quota_member = harness
            .spawn_member(
                SpawnHarnessMemberParams {
                    declaration: declaration.clone(),
                },
                SpawnHarnessMemberPayload,
            )
            .await?;
        let over_quota_plan = make_quota_plan(sub_quota)?;
        let oq_tickets = reconstruct_optional_nonce_ticket_pair(nonce_ticket_form, ticket_seed)?;
        let over_quota_req = SeedHostPinCustodyRequest::try_new(make_pin_params(
            Vec::new(),
            fixture.verified_slices.clone(),
            oq_tickets.submitted,
        ))
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let over_quota_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::PinCustody(over_quota_req),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        *seq = seq.saturating_add(1);
        let oq_key = derive_contract_stage_key(seed, *seq)?;
        let oq_res = invoke_via_entry_mode(
            entry_mode,
            declaration.member_id(),
            &over_quota_member,
            over_quota_plan,
            oq_key,
            SeedHostInvocationEnvelope::Fresh(over_quota_input),
        )
        .await;
        verify_expected_value_refusal(
            entry_mode,
            SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
            SeedHostOperationKind::PinCustody,
            oq_res,
            None,
            oq_tickets.expected,
        )?;
        verified = verified.saturating_add(1);

        // 2. MAX_OBJECT_SWARM_LOCATORS (16 vs 17) & 3. MAX_PIN_VERIFIED_SLICES (256 vs 257).
        let target_view = match role {
            SeedHostObjectRole::Ciphertext => SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: sample.deployment_id.clone(),
                object_root: fixture.root,
            },
            SeedHostObjectRole::Sidecar => SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: sample.deployment_id.clone(),
                parameter_set_digest: sample.parameter_set_digest.clone(),
                object_root: fixture.root,
            },
        };
        let mut loc_16 = Vec::with_capacity(MAX_OBJECT_SWARM_LOCATORS);
        for idx in 0..MAX_OBJECT_SWARM_LOCATORS {
            loc_16.push(build_synthetic_locator(&sel, target_view.clone(), idx)?);
        }
        let loc_member = harness
            .spawn_member(
                SpawnHarnessMemberParams {
                    declaration: declaration.clone(),
                },
                SpawnHarnessMemberPayload,
            )
            .await?;
        let base_pin_plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::PinCustody,
            Some(role),
            Some(holding_kind),
            Some(pin_finality),
        )?;
        let loc_16_req = SeedHostPinCustodyRequest::try_new(make_pin_params(
            loc_16.clone(),
            fixture.verified_slices.clone(),
            None,
        ))
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let loc_16_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::PinCustody(loc_16_req),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut loc_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
            declaration,
            member: &loc_member,
            plan_params: base_pin_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut loc_ctx, loc_16_input, None).await?;

        let verify_over_bound_pin_refusal = |params: SeedHostPinCustodyRequestConstructorParams,
                                             slot: SeedHostInputSlot,
                                             exp_ticket: Option<SeedHostSingleUseTicket>|
         -> Result<(), SeedHostContractError> {
            let Err(move_err) = SeedHostPinCustodyRequest::try_new(params) else {
                return Err(SeedHostContractError::ExpectedValueRefusalMissing {
                    entry_mode,
                    check_kind: SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
                    operation: SeedHostOperationKind::PinCustody,
                    detail: String::from("out-of-bounds PinCustody request was accepted"),
                });
            };
            let outcome: SeedHostPortReturn = Err(SeedHostError::from_move_recovery(
                SeedHostMoveRecoveryParams {
                    member_id: Some(declaration.member_id()),
                    operation: Some(SeedHostOperationKind::PinCustody),
                    slot: Some(SeedHostSlotBoundary::Input(slot)),
                    error: move_err,
                },
            ));
            verify_expected_value_refusal(
                entry_mode,
                SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
                SeedHostOperationKind::PinCustody,
                outcome,
                None,
                exp_ticket,
            )
        };

        let mut loc_17 = loc_16;
        loc_17.push(build_synthetic_locator(
            &sel,
            target_view,
            MAX_OBJECT_SWARM_LOCATORS,
        )?);
        let t17_tickets = reconstruct_optional_nonce_ticket_pair(nonce_ticket_form, ticket_seed)?;
        verify_over_bound_pin_refusal(
            make_pin_params(
                loc_17,
                fixture.verified_slices.clone(),
                t17_tickets.submitted,
            ),
            SeedHostInputSlot::Locator,
            t17_tickets.expected,
        )?;
        verified = verified.saturating_add(2);

        let slices_256 = vec![fixture.verified_slices[0].clone(); MAX_PIN_VERIFIED_SLICES];
        let sl_member = harness
            .spawn_member(
                SpawnHarnessMemberParams {
                    declaration: declaration.clone(),
                },
                SpawnHarnessMemberPayload,
            )
            .await?;
        let sl_256_req = SeedHostPinCustodyRequest::try_new(make_pin_params(
            Vec::new(),
            slices_256.clone(),
            None,
        ))
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let sl_256_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::PinCustody(sl_256_req),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut sl_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement,
            declaration,
            member: &sl_member,
            plan_params: base_pin_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut sl_ctx, sl_256_input, None).await?;

        let mut slices_257 = slices_256;
        slices_257.push(fixture.verified_slices[0].clone());
        let t257_tickets = reconstruct_optional_nonce_ticket_pair(nonce_ticket_form, ticket_seed)?;
        verify_over_bound_pin_refusal(
            make_pin_params(Vec::new(), slices_257, t257_tickets.submitted),
            SeedHostInputSlot::VerifiedSlice,
            t257_tickets.expected,
        )?;
        verified = verified.saturating_add(2);
    }

    Ok(verified)
}
