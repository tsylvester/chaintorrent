//! Persisted minimal negative regression fixtures (`malformed_sidecar_call_regression_fixtures`) and shrinking negative-case `proptest` generators (`arb_malformed_or_refused_sidecar_call_case*`) across all seven [`SidecarConsumerRefusalCategory`] variants.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use proptest::prelude::Strategy;
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexForm, GroupIndexProductOverrides, MIN_PIECE_SIZE_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, build_group_index_product,
};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarStageMemberDeclaration, SidecarStageOperationKind,
    SidecarStagePlanParams, SidecarValidatePlanParams, SidecarValidationPhase,
    SidecarValidationTargetScope, SidecarWrapPlanParams, build_sidecar_stage_member_declaration,
    build_sidecar_validate_plan_params, build_sidecar_wrap_plan_params,
};
use crate::port::SidecarStageInput;

use super::interface::{
    SidecarStageCallParams, SidecarStageCallPayload, SidecarStageInvocationEnvelope,
};
use super::interface_contract::{
    MalformedSidecarCallCaseStrategyParams, SidecarConsumerRefusalCategory,
    SidecarNegativeCallCase, SidecarNegativeCallCaseStrategy,
};
use super::mock_fixtures::{build_capsule_for_form, default_execution_idempotency_key};
use super::mock_fixtures_bundle::group_index_form_from_wire;
use super::mock_fixtures_ops::{
    BuildInputFixtureOptions, build_aligned_build_input, build_aligned_wrap_input,
};
use super::mock_fixtures_outputs::project_unconsumed_descriptors_from_input;
use super::mock_fixtures_validate::{
    build_aligned_validate_input, build_aligned_validate_input_with_locator_count,
};
use super::mock_proptest_negative_phases::{
    arb_malformed_encoding_case, arb_phase1_case, arb_phase2_case, arb_phase3_case, arb_phase4_case,
};
use super::mock_proptest_valid::admitted_plan_params_for_declaration;

pub(super) fn flip_counter_layout(layout: CounterLayout) -> CounterLayout {
    match layout {
        CounterLayout::SixtyFourIvSixtyFour => CounterLayout::NinetySixIvThirtyTwo,
        CounterLayout::NinetySixIvThirtyTwo => CounterLayout::SixtyFourIvSixtyFour,
    }
}

pub(super) fn find_validate_plan(
    declaration: &SidecarStageMemberDeclaration,
    prefer_slice: bool,
) -> SidecarValidatePlanParams {
    let admitted = admitted_plan_params_for_declaration(declaration);
    if prefer_slice
        && let Some(SidecarStagePlanParams::ValidateManifestAndSidecar(vp)) =
            admitted.iter().copied().find(|p| {
                matches!(
                    p,
                    SidecarStagePlanParams::ValidateManifestAndSidecar(v)
                        if v.target_scope == SidecarValidationTargetScope::SingleGroupVerifiedSlice
                )
            })
    {
        return vp;
    }
    if let Some(SidecarStagePlanParams::ValidateManifestAndSidecar(vp)) = admitted
        .iter()
        .copied()
        .find(|p| p.operation_kind() == SidecarStageOperationKind::ValidateManifestAndSidecar)
    {
        return vp;
    }
    build_sidecar_validate_plan_params(Default::default())
}

pub(super) fn find_wrap_plan(declaration: &SidecarStageMemberDeclaration) -> SidecarWrapPlanParams {
    let admitted = admitted_plan_params_for_declaration(declaration);
    if let Some(SidecarStagePlanParams::WrapPieceGroupKey(wp)) = admitted
        .iter()
        .copied()
        .find(|p| p.operation_kind() == SidecarStageOperationKind::WrapPieceGroupKey)
    {
        return wp;
    }
    build_sidecar_wrap_plan_params(Default::default())
}

pub(super) fn make_negative_case(
    category: SidecarConsumerRefusalCategory,
    expected_phase: Option<SidecarValidationPhase>,
    params: SidecarStageCallParams,
    input: SidecarStageInput,
) -> SidecarNegativeCallCase {
    let expected_unconsumed_descriptors = project_unconsumed_descriptors_from_input(&input);
    SidecarNegativeCallCase {
        category,
        expected_phase,
        params,
        payload: SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(input)),
        },
        expected_unconsumed_descriptors,
    }
}

fn arb_unaccepted_form_descriptor_case(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let id = declaration.identifier();
    let wrap_plan = find_wrap_plan(declaration);
    let su_wrap_plan = SidecarWrapPlanParams {
        encapsulated_key_custody: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        piece_group_key_custody: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        ..wrap_plan
    };
    let omitted_layout = CounterLayout::ALL
        .into_iter()
        .find(|layout| !declaration.accepted_counter_layouts().contains(layout));
    let omitted_cf = CredentialForm::ALL
        .into_iter()
        .find(|cf| !declaration.accepted_credential_forms().contains(cf));

    let resume_arm = (0x10_u8..=0x7F_u8)
        .prop_map(move |_| SidecarNegativeCallCase {
            category: SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
            expected_phase: None,
            params: SidecarStageCallParams {
                identifier: id,
                plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
            },
            payload: SidecarStageCallPayload {
                idempotency_key: default_execution_idempotency_key(),
                envelope: SidecarStageInvocationEnvelope::ResumeByKey,
            },
            expected_unconsumed_descriptors: Vec::new(),
        })
        .boxed();

    let saga_run_arm = (0x10_u8..=0x7F_u8)
        .prop_map(move |seed| {
            let input = SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(
                su_wrap_plan,
                0,
                seed,
            ));
            let expected_unconsumed_descriptors = project_unconsumed_descriptors_from_input(&input);
            SidecarNegativeCallCase {
                category: SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
                expected_phase: None,
                params: SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
                },
                payload: SidecarStageCallPayload {
                    idempotency_key: build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::SagaRun),
                            ..StageIdempotencyKeyConstructorParamsOverrides::default()
                        },
                    ),
                    envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(input)),
                },
                expected_unconsumed_descriptors,
            }
        })
        .boxed();

    let layout_mismatch_arm = (0x10_u8..=0x7F_u8)
        .prop_map(move |seed| {
            let mut plan = su_wrap_plan;
            plan.counter_layout =
                omitted_layout.unwrap_or_else(|| flip_counter_layout(plan.counter_layout));
            let input = SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(
                su_wrap_plan,
                0,
                seed,
            ));
            make_negative_case(
                SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::WrapPieceGroupKey(plan),
                },
                input,
            )
        })
        .boxed();

    let capsule_mismatch_arm = (0x10_u8..=0x7F_u8)
        .prop_map(move |seed| {
            let mut input = build_aligned_wrap_input(su_wrap_plan, 0, seed);
            let wrong_cf = omitted_cf.unwrap_or_else(|| {
                if su_wrap_plan.credential_form == CredentialForm::C12MpCat5Asset {
                    CredentialForm::C12MpCat3Asset
                } else {
                    CredentialForm::C12MpCat5Asset
                }
            });
            input.capsule =
                build_capsule_for_form(wrong_cf, input.parameter_set_digest.clone(), seed);
            make_negative_case(
                SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
                },
                SidecarStageInput::WrapPieceGroupKey(input),
            )
        })
        .boxed();

    prop_oneof![
        resume_arm,
        saga_run_arm,
        layout_mismatch_arm,
        capsule_mismatch_arm
    ]
    .boxed()
}

fn arb_boundary_just_outside_case(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let id = declaration.identifier();
    let val_plan = find_validate_plan(declaration, false);
    let admitted = admitted_plan_params_for_declaration(declaration);
    let build_plan_opt = admitted.into_iter().find_map(|p| match p {
        SidecarStagePlanParams::BuildHeaderSidecar(bp) => Some(bp),
        SidecarStagePlanParams::WrapPieceGroupKey(_)
        | SidecarStagePlanParams::UnwrapPieceGroupKey(_)
        | SidecarStagePlanParams::ValidateManifestAndSidecar(_) => None,
    });

    let zero_locators_arm = (0x20_u8..=0xCF_u8)
        .prop_map(move |seed| {
            let mut input = build_aligned_validate_input(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                seed,
            );
            input.sidecar_locators.clear();
            make_negative_case(
                SidecarConsumerRefusalCategory::BoundaryJustOutside,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();

    let over_max_locators_arm = (0x20_u8..=0xCF_u8)
        .prop_map(move |seed| {
            let mut input = build_aligned_validate_input_with_locator_count(
                val_plan,
                MIN_PIECE_SIZE_BYTES,
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                1,
                0,
                MAX_LOCATORS_PER_SWARM_OBJECT,
                seed,
            );
            if let Some(first) = input.sidecar_locators.first().cloned() {
                input.sidecar_locators.push(first);
            }
            make_negative_case(
                SidecarConsumerRefusalCategory::BoundaryJustOutside,
                None,
                SidecarStageCallParams {
                    identifier: id,
                    plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_plan),
                },
                SidecarStageInput::ValidateManifestAndSidecar(input),
            )
        })
        .boxed();

    if let Some(bp) = build_plan_opt {
        let build_slot_mismatch_arm = (0x20_u8..=0xCF_u8)
            .prop_map(move |seed| {
                let mut input = build_aligned_build_input(
                    bp,
                    BuildInputFixtureOptions {
                        piece_bytes: MIN_PIECE_SIZE_BYTES,
                        group_bytes: PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                        group_count: 1,
                        single_use_deployment_id: true,
                        attach_single_use_coins: true,
                        seed,
                    },
                );
                let alt_form = match group_index_form_from_wire(bp.geometry_wire_encoding) {
                    GroupIndexForm::EvmAbi => GroupIndexForm::FieldFrame,
                    GroupIndexForm::FieldFrame => GroupIndexForm::EvmAbi,
                };
                match &mut input.build_source {
                    crate::port::SidecarBuildSourceInput::EncapsulateAndWrap { groups, .. } => {
                        if let Some(first) = groups.first_mut() {
                            first.group_index =
                                build_group_index_product(GroupIndexProductOverrides {
                                    form: Some(alt_form),
                                    view: None,
                                });
                        }
                    }
                    crate::port::SidecarBuildSourceInput::PreWrappedEntries {
                        entry_form, ..
                    } => {
                        *entry_form =
                            if *entry_form == SidecarEntryFormDescriptor::C12MpCat5AssetKmac256 {
                                SidecarEntryFormDescriptor::C12MpCat3AssetKmac256
                            } else {
                                SidecarEntryFormDescriptor::C12MpCat5AssetKmac256
                            };
                    }
                }
                make_negative_case(
                    SidecarConsumerRefusalCategory::BoundaryJustOutside,
                    None,
                    SidecarStageCallParams {
                        identifier: id,
                        plan_params: SidecarStagePlanParams::BuildHeaderSidecar(bp),
                    },
                    SidecarStageInput::BuildHeaderSidecar(input),
                )
            })
            .boxed();
        prop_oneof![
            zero_locators_arm,
            over_max_locators_arm,
            build_slot_mismatch_arm
        ]
        .boxed()
    } else {
        prop_oneof![zero_locators_arm, over_max_locators_arm].boxed()
    }
}

/// Shrinking negative-case `proptest` generator targeting a single [`SidecarConsumerRefusalCategory`] over `params.declaration`.
pub fn arb_malformed_or_refused_sidecar_call_case_for_category(
    params: MalformedSidecarCallCaseStrategyParams<'_>,
) -> SidecarNegativeCallCaseStrategy {
    match params.category {
        SidecarConsumerRefusalCategory::UnacceptedFormDescriptor => {
            arb_unaccepted_form_descriptor_case(params.declaration)
        }
        SidecarConsumerRefusalCategory::BoundaryJustOutside => {
            arb_boundary_just_outside_case(params.declaration)
        }
        SidecarConsumerRefusalCategory::PreDecapsulationHashCardOrRelease => {
            arb_phase1_case(params.declaration)
        }
        SidecarConsumerRefusalCategory::PreDecapsulationGeometryOrCounterBounds => {
            arb_phase2_case(params.declaration)
        }
        SidecarConsumerRefusalCategory::PreDecapsulationLiveSetOrSidecarRoot => {
            arb_phase3_case(params.declaration)
        }
        SidecarConsumerRefusalCategory::PreDecapsulationEntryOrCapsule => {
            arb_phase4_case(params.declaration)
        }
        SidecarConsumerRefusalCategory::MalformedCanonicalEncoding => {
            arb_malformed_encoding_case(params.declaration)
        }
    }
}

/// Shrinking negative-case `proptest` generator sampling across all seven [`SidecarConsumerRefusalCategory`] categories for `declaration`.
pub fn arb_malformed_or_refused_sidecar_call_case_for_declaration(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarNegativeCallCaseStrategy {
    let arms = [
        SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
        SidecarConsumerRefusalCategory::BoundaryJustOutside,
        SidecarConsumerRefusalCategory::PreDecapsulationHashCardOrRelease,
        SidecarConsumerRefusalCategory::PreDecapsulationGeometryOrCounterBounds,
        SidecarConsumerRefusalCategory::PreDecapsulationLiveSetOrSidecarRoot,
        SidecarConsumerRefusalCategory::PreDecapsulationEntryOrCapsule,
        SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
    ]
    .into_iter()
    .map(|category| {
        arb_malformed_or_refused_sidecar_call_case_for_category(
            MalformedSidecarCallCaseStrategyParams {
                declaration,
                category,
            },
        )
    });
    Union::new(arms).boxed()
}

/// Shrinking negative-case `proptest` generator sampling across all seven [`SidecarConsumerRefusalCategory`] categories over the default member declaration.
pub fn arb_malformed_or_refused_sidecar_call_case() -> SidecarNegativeCallCaseStrategy {
    let declaration = build_sidecar_stage_member_declaration(Default::default());
    arb_malformed_or_refused_sidecar_call_case_for_declaration(&declaration)
}
