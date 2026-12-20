//! Deterministic persisted minimal negative regression fixtures (`malformed_sidecar_call_regression_fixtures`) replayed ahead of seeded `proptest` generation.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, arb_malformed_capsule_product,
};
use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::piece_geometry::{
    GroupIndexConstructorParamsOverrides, GroupIndexProductOverrides, GroupIndexViewOverrides,
    MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, build_group_index,
    build_group_index_product, build_group_index_view,
};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarStageMemberDeclaration, SidecarStagePlanParams,
    SidecarValidationPhase, SidecarValidationTargetScope, SidecarWrapPlanParams,
    malformed_header_sidecar_bundle_regression_fixtures,
};
use crate::port::{SidecarStageInput, SidecarVerificationCarrierInput};

use super::interface::{
    SidecarStageCallParams, SidecarStageCallPayload, SidecarStageInvocationEnvelope,
};
use super::interface_contract::{SidecarConsumerRefusalCategory, SidecarNegativeCallCase};
use super::mock_fixtures::{
    build_dep_id, build_param_digest, build_parameter_set_for_form, build_sidecar_entry_for_params,
    default_execution_idempotency_key,
};
use super::mock_fixtures_bundle::{
    build_geometry_product, group_index_form_from_wire, piece_geometry_form_from_parts,
};
use super::mock_fixtures_ops::build_aligned_wrap_input;
use super::mock_fixtures_outputs::project_unconsumed_descriptors_from_input;
use super::mock_fixtures_validate::{
    build_aligned_validate_input, build_aligned_validate_input_with_locator_count,
};
use super::mock_proptest_negative::{
    find_validate_plan, find_wrap_plan, flip_counter_layout, make_negative_case,
};

/// Deterministic persisted minimal negative regression fixtures applicable to `declaration`, replayed ahead of seeded `proptest` cases.
#[must_use]
pub fn malformed_sidecar_call_regression_fixtures(
    declaration: &SidecarStageMemberDeclaration,
) -> Vec<SidecarNegativeCallCase> {
    let id = declaration.identifier();
    let wrap_plan = find_wrap_plan(declaration);
    let su_wrap_plan = SidecarWrapPlanParams {
        encapsulated_key_custody: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        piece_group_key_custody: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        ..wrap_plan
    };
    let val_full_plan = find_validate_plan(declaration, false);
    let val_slice_plan = find_validate_plan(declaration, true);

    let mut fixtures = Vec::new();

    // 1. UnacceptedFormDescriptor: ResumeByKey on non-irreversible member.
    fixtures.push(SidecarNegativeCallCase {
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
    });

    // 2. UnacceptedFormDescriptor: SagaRun idempotency key with single-use move recovery.
    let su_wrap_input =
        SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(su_wrap_plan, 0, 0x22));
    let su_descs = project_unconsumed_descriptors_from_input(&su_wrap_input);
    fixtures.push(SidecarNegativeCallCase {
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
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(su_wrap_input)),
        },
        expected_unconsumed_descriptors: su_descs,
    });

    // 3. UnacceptedFormDescriptor: single-use WrapPieceGroupKey with mismatched counter layout on plan vs input.
    let mut bad_layout_plan = su_wrap_plan;
    bad_layout_plan.counter_layout = flip_counter_layout(su_wrap_plan.counter_layout);
    fixtures.push(make_negative_case(
        SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
        None,
        SidecarStageCallParams {
            identifier: id,
            plan_params: SidecarStagePlanParams::WrapPieceGroupKey(bad_layout_plan),
        },
        SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(su_wrap_plan, 0, 0x24)),
    ));

    // 4. BoundaryJustOutside: 0 sidecar locators on ValidateManifestAndSidecar.
    let mut zero_loc = build_aligned_validate_input(
        val_full_plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        0x26,
    );
    zero_loc.sidecar_locators.clear();
    fixtures.push(make_negative_case(
        SidecarConsumerRefusalCategory::BoundaryJustOutside,
        None,
        SidecarStageCallParams {
            identifier: id,
            plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_full_plan),
        },
        SidecarStageInput::ValidateManifestAndSidecar(zero_loc),
    ));

    // 5. BoundaryJustOutside: MAX_LOCATORS_PER_SWARM_OBJECT + 1 sidecar locators.
    let mut over_loc = build_aligned_validate_input_with_locator_count(
        val_full_plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        MAX_LOCATORS_PER_SWARM_OBJECT,
        0x27,
    );
    if let Some(first) = over_loc.sidecar_locators.first().cloned() {
        over_loc.sidecar_locators.push(first);
    }
    fixtures.push(make_negative_case(
        SidecarConsumerRefusalCategory::BoundaryJustOutside,
        None,
        SidecarStageCallParams {
            identifier: id,
            plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_full_plan),
        },
        SidecarStageInput::ValidateManifestAndSidecar(over_loc),
    ));

    // 6. Phase 1 (ReleaseAndHashCardAdmission): deployment_id disagrees with hash_card.
    let mut p1 = build_aligned_validate_input(
        val_full_plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        0x29,
    );
    p1.deployment_id = build_dep_id(0xAA);
    fixtures.push(make_negative_case(
        SidecarConsumerRefusalCategory::PreDecapsulationHashCardOrRelease,
        Some(SidecarValidationPhase::ReleaseAndHashCardAdmission),
        SidecarStageCallParams {
            identifier: id,
            plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_full_plan),
        },
        SidecarStageInput::ValidateManifestAndSidecar(p1),
    ));

    // 7. Phase 2 (ManifestGeometryAndExtentBounds): out-of-bounds target_group_index or geometry mismatch.
    let mut p2 = build_aligned_validate_input(
        val_slice_plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        0x2B,
    );
    if val_slice_plan.target_scope == SidecarValidationTargetScope::SingleGroupVerifiedSlice {
        let oob = build_group_index(GroupIndexConstructorParamsOverrides { index: Some(9) });
        p2.target_group_index = Some(build_group_index_product(GroupIndexProductOverrides {
            form: Some(group_index_form_from_wire(
                val_slice_plan.geometry_wire_encoding,
            )),
            view: Some(build_group_index_view(GroupIndexViewOverrides {
                group_index: Some(oob),
            })),
        }));
    } else {
        let g_form = piece_geometry_form_from_parts(
            val_slice_plan.geometry_wire_encoding,
            val_slice_plan.counter_layout,
            val_slice_plan.extent_wire_width,
        );
        p2.piece_geometry = build_geometry_product(
            g_form,
            MIN_PIECE_SIZE_BYTES,
            PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
            3,
        );
    }
    fixtures.push(make_negative_case(
        SidecarConsumerRefusalCategory::PreDecapsulationGeometryOrCounterBounds,
        Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds),
        SidecarStageCallParams {
            identifier: id,
            plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_slice_plan),
        },
        SidecarStageInput::ValidateManifestAndSidecar(p2),
    ));

    // 8. Phase 3 (LiveParameterSetAndSidecarRoot): non-live parameter_set not in hash_card.live_sidecars.
    let mut p3 = build_aligned_validate_input(
        val_full_plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        0x2D,
    );
    p3.parameter_set =
        build_parameter_set_for_form(val_full_plan.credential_form, build_param_digest(0xCB));
    fixtures.push(make_negative_case(
        SidecarConsumerRefusalCategory::PreDecapsulationLiveSetOrSidecarRoot,
        Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot),
        SidecarStageCallParams {
            identifier: id,
            plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_full_plan),
        },
        SidecarStageInput::ValidateManifestAndSidecar(p3),
    ));

    // 9. Phase 4 (EntryAndCapsuleWellFormedness): candidate entry carries wrong deployment_id.
    let mut p4 = build_aligned_validate_input(
        val_slice_plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        0x2F,
    );
    let entry_form = SidecarEntryFormDescriptor::resolve(
        val_slice_plan.credential_form,
        val_slice_plan.wrap_suite,
    )
    .expect("validate plan resolves SidecarEntryFormDescriptor");
    match &mut p4.verification_carrier {
        SidecarVerificationCarrierInput::VerifiedGroupSlice {
            candidate_entry, ..
        } => {
            *candidate_entry = build_sidecar_entry_for_params(
                entry_form,
                val_slice_plan.counter_layout,
                &build_dep_id(0xDE),
                &build_param_digest(0xDF),
                build_group_index(GroupIndexConstructorParamsOverrides { index: Some(0) }),
                0x77,
            );
        }
        SidecarVerificationCarrierInput::FullBundle(bundle) => {
            let malformed = malformed_header_sidecar_bundle_regression_fixtures(bundle.form());
            if let Some(first) = malformed.into_iter().next() {
                *bundle = first;
            }
        }
    }
    fixtures.push(make_negative_case(
        SidecarConsumerRefusalCategory::PreDecapsulationEntryOrCapsule,
        Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness),
        SidecarStageCallParams {
            identifier: id,
            plan_params: SidecarStagePlanParams::ValidateManifestAndSidecar(val_slice_plan),
        },
        SidecarStageInput::ValidateManifestAndSidecar(p4),
    ));

    // 10. MalformedCanonicalEncoding: single-use WrapPieceGroupKey with deterministic corrupt CapsuleProduct.
    let mut bad_enc_wrap = build_aligned_wrap_input(su_wrap_plan, 0, 0x33);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x33_u8; 32]),
    );
    let cap_form = CapsuleFormDescriptor::from_credential_form(su_wrap_plan.credential_form);
    if let Ok(tree) = arb_malformed_capsule_product(cap_form).new_tree(&mut runner) {
        bad_enc_wrap.capsule = tree.current();
        fixtures.push(make_negative_case(
            SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
            None,
            SidecarStageCallParams {
                identifier: id,
                plan_params: SidecarStagePlanParams::WrapPieceGroupKey(su_wrap_plan),
            },
            SidecarStageInput::WrapPieceGroupKey(bad_enc_wrap),
        ));
    }

    fixtures
}
