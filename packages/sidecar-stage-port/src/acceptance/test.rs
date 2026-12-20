//! Unit tests for closed-set ordering, lifecycle spellings, inherited slot bindings, and `test-support` builders and function mock.

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    SidecarCrossSlotRelation, SidecarInputSlot, SidecarRequiredInnerFamily, SidecarStageInputForm,
    SidecarStageMemberDeclarationOverrides, SidecarStageOperationKind, SidecarStagePlanParams,
    build_sidecar_build_input_form, build_sidecar_build_plan_params,
    build_sidecar_stage_member_declaration, build_sidecar_unwrap_input_form,
    build_sidecar_unwrap_plan_params, build_sidecar_validate_input_form,
    build_sidecar_validate_plan_params, build_sidecar_wrap_input_form,
    build_sidecar_wrap_plan_params,
};

use super::{
    AcceptSidecarStageFormsFn, SidecarAssetParameterSetSlot, SidecarAssetParameterSetSlotOverrides,
    SidecarGeometryPlanPolicy, SidecarMemoryOnlySecretSlotBindingOverrides,
    SidecarParameterSetLifecycleState, SidecarParameterSetLivenessPolicy,
    SidecarPlannedGeometryBounds, SidecarPlannedGeometryBoundsOverrides,
    SidecarSingleUseInputBindingOverrides, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceDepsOverrides, SidecarStageAcceptanceParamsOverrides,
    SidecarStageAcceptancePayloadOverrides, SidecarStageAcceptedFormsOverrides,
    SidecarUnmetDeclarationConstraint, SidecarUnmetInnerCapability, accept_sidecar_stage_forms,
    build_sidecar_asset_parameter_set_slot, build_sidecar_memory_only_secret_slot_binding,
    build_sidecar_planned_geometry_bounds, build_sidecar_single_use_input_binding,
    build_sidecar_stage_acceptance_deps, build_sidecar_stage_acceptance_params,
    build_sidecar_stage_acceptance_payload, build_sidecar_stage_accepted_forms,
    mock_accept_sidecar_stage_forms,
};

/// Covers: IC-05, CR-06, BRANCH-CLOSED-SET-ORDER
/// Contract: SidecarParameterSetLifecycleState::ALL and BTreeSet iteration match in strictly ascending wire_code order, every parameterized closed-set enum orders all declared variants in ascending order and orders same-variant values by differing field, and closed-set structs are totally ordered.
/// Arrange: all SidecarParameterSetLifecycleState variants, complete declared-order variant arrays plus same-variant single-field pairs for SidecarParameterSetLivenessPolicy, SidecarGeometryPlanPolicy, SidecarUnmetDeclarationConstraint (all 14 variants), and SidecarUnmetInnerCapability (all 4 variants), and distinct pairs of every closed-set struct.
/// Act: compare adjacent ALL entries, iterate BTreeSet<SidecarParameterSetLifecycleState>, compare adjacent declared variants and same-variant differing-field pairs for every parameterized enum, and compare distinct struct pairs.
/// Assert: ALL matches BTreeSet iteration with strictly ascending nonzero wire codes, every parameterized enum ascends across all declared variants and orders same-variant pairs by differing field, and every struct pair orders deterministically.
#[test]
fn closed_set_types_maintain_canonical_total_ordering() {
    // Arrange
    let all = SidecarParameterSetLifecycleState::ALL;
    let state_set: BTreeSet<SidecarParameterSetLifecycleState> = all.into_iter().collect();
    let slot_a = build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
        slot_ordinal: Some(0),
        ..Default::default()
    });
    let slot_b = build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
        slot_ordinal: Some(1),
        ..Default::default()
    });
    let liveness_variants = [
        SidecarParameterSetLivenessPolicy::SingleTargetActiveSet,
        SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
            registered_sets: BTreeSet::from([slot_a]),
            covered_live_set_ordinals: BTreeSet::from([0]),
            target_slot_ordinal: 0,
        },
    ];
    let liveness_same_variant_hi = SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
        registered_sets: BTreeSet::from([slot_a]),
        covered_live_set_ordinals: BTreeSet::from([0]),
        target_slot_ordinal: 1,
    };
    let bounds_a = build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
        total_extent_bytes: Some(0),
        target_group_index: Some(None),
        ..Default::default()
    });
    let bounds_b = build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
        total_extent_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES)),
        target_group_index: Some(Some(0)),
        ..Default::default()
    });
    let geom_variants = [
        SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly,
        SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(bounds_a),
    ];
    let geom_same_variant_hi = SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(bounds_b);
    let constraint_variants = [
        SidecarUnmetDeclarationConstraint::Operation(SidecarStageOperationKind::WrapPieceGroupKey),
        SidecarUnmetDeclarationConstraint::CredentialForm(CredentialForm::C12MpCat5Asset),
        SidecarUnmetDeclarationConstraint::WrapSuite(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        SidecarUnmetDeclarationConstraint::CounterLayout(CounterLayout::SixtyFourIvSixtyFour),
        SidecarUnmetDeclarationConstraint::CommitmentScheme(CommitmentSchemeId::CtMerkle512_4kV1),
        SidecarUnmetDeclarationConstraint::PlaintextDisclosure(PlaintextRootDisclosureMode::Public),
        SidecarUnmetDeclarationConstraint::AuthorityPosture(
            DeploymentAuthorityPosture::FirstFinderEscrow,
        ),
        SidecarUnmetDeclarationConstraint::HashCardForm(
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        ),
        SidecarUnmetDeclarationConstraint::ReleaseSetForm(
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        ),
        SidecarUnmetDeclarationConstraint::MerkleCodec(MerkleCodecKind::FieldFrame),
        SidecarUnmetDeclarationConstraint::GeometryWireEncoding(
            PieceGeometryWireEncoding::FieldFrame,
        ),
        SidecarUnmetDeclarationConstraint::ExtentWireWidth(ExtentWireWidth::SixtyFour),
        SidecarUnmetDeclarationConstraint::SwarmLocatorKind(SwarmLocatorKind::BitTorrentV1),
        SidecarUnmetDeclarationConstraint::CrossSlotRelation(
            SidecarCrossSlotRelation::OptionH1WrapSuiteCapability,
        ),
    ];
    let constraint_same_variant_hi = SidecarUnmetDeclarationConstraint::Operation(
        SidecarStageOperationKind::UnwrapPieceGroupKey,
    );
    let inner_variants = [
        SidecarUnmetInnerCapability::RequiredFamily(SidecarRequiredInnerFamily::Hashing),
        SidecarUnmetInnerCapability::KemConstruction(SuiteKemConstructionIdentifier::C12Mp),
        SidecarUnmetInnerCapability::WrappingKdf(SuiteKdfIdentifier::Kmac256),
        SidecarUnmetInnerCapability::PayloadCipher(SuitePayloadCipherIdentifier::Aes256Ctr),
    ];
    let inner_same_variant_hi =
        SidecarUnmetInnerCapability::RequiredFamily(SidecarRequiredInnerFamily::Kdf);
    let secret_a = build_sidecar_memory_only_secret_slot_binding(
        SidecarMemoryOnlySecretSlotBindingOverrides {
            slot: Some(SidecarInputSlot::EncapsulatedKey),
            ..Default::default()
        },
    );
    let secret_b = build_sidecar_memory_only_secret_slot_binding(
        SidecarMemoryOnlySecretSlotBindingOverrides {
            slot: Some(SidecarInputSlot::PieceGroupKey),
            ..Default::default()
        },
    );
    let single_a = build_sidecar_single_use_input_binding(SidecarSingleUseInputBindingOverrides {
        slot: Some(SidecarInputSlot::EncapsulatedKey),
        ..Default::default()
    });
    let single_b = build_sidecar_single_use_input_binding(SidecarSingleUseInputBindingOverrides {
        slot: Some(SidecarInputSlot::PieceGroupKey),
        ..Default::default()
    });
    let params_a =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides::default());
    let params_b = build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
        liveness_policy: Some(liveness_variants[1].clone()),
        ..Default::default()
    });
    let accepted_a =
        build_sidecar_stage_accepted_forms(SidecarStageAcceptedFormsOverrides::default());
    let accepted_b = build_sidecar_stage_accepted_forms(SidecarStageAcceptedFormsOverrides {
        computed_group_count: Some(Some(4)),
        ..Default::default()
    });

    // Act
    let iterated: Vec<SidecarParameterSetLifecycleState> = state_set.into_iter().collect();
    let deps_ord = SidecarStageAcceptanceDeps.cmp(&SidecarStageAcceptanceDeps);

    // Assert
    assert_eq!(iterated, all.to_vec());
    assert!(all.iter().all(|state| state.wire_code() != 0_u8));
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in liveness_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(liveness_variants[1] < liveness_same_variant_hi);
    for pair in geom_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(geom_variants[1] < geom_same_variant_hi);
    for pair in constraint_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(constraint_variants[0] < constraint_same_variant_hi);
    for pair in inner_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(inner_variants[0] < inner_same_variant_hi);
    assert!(slot_a < slot_b);
    assert!(bounds_a < bounds_b);
    assert!(secret_a < secret_b);
    assert!(single_a < single_b);
    assert_eq!(deps_ord, std::cmp::Ordering::Equal);
    assert!(params_a < params_b);
    assert!(accepted_a < accepted_b);
} // closed_set_types_maintain_canonical_total_ordering

/// Covers: IC-05, CR-06, BRANCH-LIFECYCLE-STATE-SPELLING-AND-WIRE-CODE
/// Contract: SidecarParameterSetLifecycleState::name and wire_code map every closed variant to distinct lowercase snake-case spellings and nonzero wire codes 1..=3.
/// Arrange: Unregistered, Live, and RetiredZeroLiveEntitlements.
/// Act: evaluate name() and wire_code() on each variant.
/// Assert: exact spellings and wire codes [1, 2, 3] are returned with 0_u8 absent from ALL.
#[test]
fn lifecycle_state_exposes_canonical_names_and_nonzero_wire_codes() {
    // Arrange
    let cases = [
        (
            SidecarParameterSetLifecycleState::Unregistered,
            "unregistered",
            1_u8,
        ),
        (SidecarParameterSetLifecycleState::Live, "live", 2_u8),
        (
            SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements,
            "retired_zero_live_entitlements",
            3_u8,
        ),
    ];

    // Act
    let evaluated: Vec<(&'static str, u8, &str, u8)> = cases
        .into_iter()
        .map(|(state, expected_name, expected_code)| {
            (
                state.name(),
                state.wire_code(),
                expected_name,
                expected_code,
            )
        })
        .collect();
    let all_nonzero = SidecarParameterSetLifecycleState::ALL
        .iter()
        .all(|state| state.wire_code() != 0_u8);

    // Assert
    for (actual_name, actual_code, expected_name, expected_code) in evaluated {
        assert_eq!(actual_name, expected_name);
        assert_eq!(actual_code, expected_code);
    }
    assert!(all_nonzero);
} // lifecycle_state_exposes_canonical_names_and_nonzero_wire_codes

/// Covers: IC-05, CR-06, BRANCH-ACCEPTED-FORMS-INHERITED-SLOT-BINDINGS
/// Contract: SidecarStageAcceptedForms::inherited_slot_bindings delegates to output_form.inherited_slot_bindings across all four SidecarStageOperationKind variants.
/// Arrange: admitted SidecarStageAcceptedForms across WrapPieceGroupKey, UnwrapPieceGroupKey, BuildHeaderSidecar, and ValidateManifestAndSidecar.
/// Act: invoke accept_sidecar_stage_forms and query inherited_slot_bindings() on each admitted record.
/// Assert: each operation returns the exact static inheritance table of its output_form.
#[test]
fn accepted_forms_inherited_slot_bindings_delegates_across_all_four_operations() {
    // Arrange
    let deps = build_sidecar_stage_acceptance_deps(SidecarStageAcceptanceDepsOverrides::default());
    let decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());
    let cases = [
        (
            SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
                Default::default(),
            )),
            SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
                Default::default(),
            )),
        ),
        (
            SidecarStagePlanParams::UnwrapPieceGroupKey(build_sidecar_unwrap_plan_params(
                Default::default(),
            )),
            SidecarStageInputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_input_form(
                Default::default(),
            )),
        ),
        (
            SidecarStagePlanParams::BuildHeaderSidecar(build_sidecar_build_plan_params(
                Default::default(),
            )),
            SidecarStageInputForm::BuildHeaderSidecar(build_sidecar_build_input_form(
                Default::default(),
            )),
        ),
        (
            SidecarStagePlanParams::ValidateManifestAndSidecar(build_sidecar_validate_plan_params(
                Default::default(),
            )),
            SidecarStageInputForm::ValidateManifestAndSidecar(build_sidecar_validate_input_form(
                Default::default(),
            )),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(plan, input_form)| {
            let params =
                build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
                    stage_plan_params: Some(plan),
                    ..Default::default()
                });
            let payload = build_sidecar_stage_acceptance_payload(
                &decl,
                SidecarStageAcceptancePayloadOverrides {
                    input_form: Some(input_form),
                },
            );
            accept_sidecar_stage_forms(&deps, params, payload)
                .expect("valid operation fixture must be admitted")
        })
        .collect();

    // Assert
    for accepted in results {
        assert_eq!(
            accepted.inherited_slot_bindings(),
            accepted.output_form.inherited_slot_bindings()
        );
        assert!(!accepted.inherited_slot_bindings().is_empty());
    }
} // accepted_forms_inherited_slot_bindings_delegates_across_all_four_operations

/// Covers: IC-05, CR-06, BRANCH-TEST-SUPPORT-BUILDERS-AND-FUNCTION-MOCK
/// Contract: all eight test-support builders populate valid defaults passing accept_sidecar_stage_forms, apply Some overrides verbatim, and mock_accept_sidecar_stage_forms satisfies AcceptSidecarStageFormsFn.
/// Arrange: default and overridden invocations of every acceptance builder plus function-pointer binding of mock_accept_sidecar_stage_forms and accept_sidecar_stage_forms.
/// Act: evaluate accept_sidecar_stage_forms on default built inputs, invoke mock_accept_sidecar_stage_forms through AcceptSidecarStageFormsFn, and inspect overridden values.
/// Assert: default accept_sidecar_stage_forms equals build_sidecar_stage_accepted_forms(Default::default()), mock returns identical Ok(...), and overrides apply verbatim.
#[test]
fn test_support_builders_and_function_mock_satisfy_contract() {
    // Arrange
    let deps = build_sidecar_stage_acceptance_deps(SidecarStageAcceptanceDepsOverrides::default());
    let decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());
    let params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides::default());
    let payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );
    let real_fn: AcceptSidecarStageFormsFn = accept_sidecar_stage_forms;
    let mock_fn: AcceptSidecarStageFormsFn = mock_accept_sidecar_stage_forms;

    // Act
    let real_result = real_fn(&deps, params.clone(), payload);
    let mock_result = mock_fn(&deps, params, payload);
    let custom_slot =
        build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
            slot_ordinal: Some(7),
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
            lifecycle_state: Some(SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements),
            has_live_entitlements: Some(false),
        });
    let custom_bounds =
        build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
            piece_size_bytes: Some(32_768),
            piece_group_size_bytes: Some(65_536),
            total_extent_bytes: Some(131_072),
            target_group_index: Some(Some(1)),
        });

    // Assert
    let expected_default =
        build_sidecar_stage_accepted_forms(SidecarStageAcceptedFormsOverrides::default());
    assert_eq!(real_result, Ok(expected_default.clone()));
    assert_eq!(mock_result, Ok(expected_default));
    assert_eq!(
        custom_slot,
        SidecarAssetParameterSetSlot {
            slot_ordinal: 7,
            credential_form: CredentialForm::C12MpCat3Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            lifecycle_state: SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements,
            has_live_entitlements: false,
        }
    );
    assert_eq!(
        custom_bounds,
        SidecarPlannedGeometryBounds {
            piece_size_bytes: 32_768,
            piece_group_size_bytes: 65_536,
            total_extent_bytes: 131_072,
            target_group_index: Some(1),
        }
    );
} // test_support_builders_and_function_mock_satisfy_contract
