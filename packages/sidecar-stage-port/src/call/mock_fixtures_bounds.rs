//! Internal `test-support` exact-declared-bound valid case synthesizer for [`super::contract_consumer`].

use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, MIN_PIECE_SIZE_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
};

use crate::declaration::{
    SidecarStageMemberDeclaration, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarValidationTargetScope,
};
use crate::port::SidecarStageInput;

use super::interface::{
    SidecarStageCallParams, SidecarStageCallPayload, SidecarStageInvocationEnvelope,
};
use super::interface_contract::SidecarStageCallCase;
use super::mock_fixtures::default_execution_idempotency_key;
use super::mock_fixtures_ops::{
    BuildInputFixtureOptions, build_aligned_build_input, build_aligned_unwrap_input,
    build_aligned_wrap_input,
};
use super::mock_fixtures_validate::build_aligned_validate_input_with_locator_count;

pub(super) fn build_exact_declared_bound_cases(
    declaration: &SidecarStageMemberDeclaration,
    admitted_plans: &[SidecarStagePlanParams],
) -> Vec<SidecarStageCallCase> {
    let id = declaration.identifier();
    let mut cases = Vec::new();
    let push_case = |cases: &mut Vec<SidecarStageCallCase>,
                     plan_params: SidecarStagePlanParams,
                     input: SidecarStageInput| {
        let input_form = input.received_input_form();
        if let Ok(expected_output_form) = plan_params.resolve_output_form(input_form) {
            cases.push(SidecarStageCallCase {
                params: SidecarStageCallParams {
                    identifier: id,
                    plan_params,
                },
                payload: SidecarStageCallPayload {
                    idempotency_key: default_execution_idempotency_key(),
                    envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(input)),
                },
                expected_output_form,
            });
        }
    };

    if let Some(SidecarStagePlanParams::BuildHeaderSidecar(plan)) = admitted_plans
        .iter()
        .copied()
        .find(|p| p.operation_kind() == SidecarStageOperationKind::BuildHeaderSidecar)
    {
        for (piece_b, group_b, count, seed) in [
            (MIN_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, 0_u64, 0x21_u8),
            (
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1_u64,
                0x22_u8,
            ),
            (
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1_u64,
                0x23_u8,
            ),
        ] {
            let input = SidecarStageInput::BuildHeaderSidecar(build_aligned_build_input(
                plan,
                BuildInputFixtureOptions {
                    piece_bytes: piece_b,
                    group_bytes: group_b,
                    group_count: count,
                    single_use_deployment_id: false,
                    attach_single_use_coins: false,
                    seed,
                },
            ));
            push_case(
                &mut cases,
                SidecarStagePlanParams::BuildHeaderSidecar(plan),
                input,
            );
        }
    }

    if let Some(SidecarStagePlanParams::ValidateManifestAndSidecar(plan)) =
        admitted_plans.iter().copied().find(|p| {
            matches!(
                p,
                SidecarStagePlanParams::ValidateManifestAndSidecar(vp)
                    if vp.target_scope == SidecarValidationTargetScope::FullSidecarBundle
            )
        })
    {
        let zero_group = build_aligned_validate_input_with_locator_count(
            plan,
            MIN_PIECE_SIZE_BYTES,
            PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
            0,
            0,
            1,
            0x31,
        );
        push_case(
            &mut cases,
            SidecarStagePlanParams::ValidateManifestAndSidecar(plan),
            SidecarStageInput::ValidateManifestAndSidecar(zero_group),
        );
        let max_loc = build_aligned_validate_input_with_locator_count(
            plan,
            MIN_PIECE_SIZE_BYTES,
            CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
            1,
            0,
            MAX_LOCATORS_PER_SWARM_OBJECT,
            0x32,
        );
        push_case(
            &mut cases,
            SidecarStagePlanParams::ValidateManifestAndSidecar(plan),
            SidecarStageInput::ValidateManifestAndSidecar(max_loc),
        );
    }

    if let Some(SidecarStagePlanParams::WrapPieceGroupKey(plan)) = admitted_plans
        .iter()
        .copied()
        .find(|p| p.operation_kind() == SidecarStageOperationKind::WrapPieceGroupKey)
    {
        let boundary_idx = match plan.counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => 1_u64 << 20,
            CounterLayout::NinetySixIvThirtyTwo => (1_u64 << 22).saturating_sub(1),
        };
        let input = SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(
            plan,
            boundary_idx,
            0x41,
        ));
        push_case(
            &mut cases,
            SidecarStagePlanParams::WrapPieceGroupKey(plan),
            input,
        );
    }
    if let Some(SidecarStagePlanParams::UnwrapPieceGroupKey(plan)) = admitted_plans
        .iter()
        .copied()
        .find(|p| p.operation_kind() == SidecarStageOperationKind::UnwrapPieceGroupKey)
    {
        let boundary_idx = match plan.counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => 1_u64 << 20,
            CounterLayout::NinetySixIvThirtyTwo => (1_u64 << 22).saturating_sub(1),
        };
        let input = SidecarStageInput::UnwrapPieceGroupKey(build_aligned_unwrap_input(
            plan,
            boundary_idx,
            0x42,
        ));
        push_case(
            &mut cases,
            SidecarStagePlanParams::UnwrapPieceGroupKey(plan),
            input,
        );
    }

    cases
}
