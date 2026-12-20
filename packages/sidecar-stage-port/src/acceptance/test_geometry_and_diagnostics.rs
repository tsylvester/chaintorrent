//! Unit tests for planned geometry / group-index refusals and checked sidecar object / Bao outboard byte-ceiling refusals.

use std::error::Error;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_OUTBOARD_PAYLOAD_BYTES, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, CounterLayout, ExtentWireWidth, MIN_PIECE_SIZE_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometryError, PieceGeometryForm,
};

use crate::declaration::{
    MAX_SIDECAR_SWARM_OBJECT_BYTES, SidecarBuildInputFormOverrides,
    SidecarBuildPlanParamsOverrides, SidecarStageInputForm, SidecarStageMemberDeclarationOverrides,
    SidecarStageOperationKind, SidecarStagePlanParams, build_sidecar_build_input_form,
    build_sidecar_build_plan_params, build_sidecar_stage_member_declaration,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    SidecarGeometryPlanPolicy, SidecarPlannedGeometryBoundsOverrides, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParamsOverrides, SidecarStageAcceptancePayloadOverrides,
    SidecarStageCompositionRefusal, accept_sidecar_stage_forms,
    build_sidecar_planned_geometry_bounds, build_sidecar_stage_acceptance_params,
    build_sidecar_stage_acceptance_payload,
};

/// Covers: IC-05, CR-06, BRANCH-PLANNED-GEOMETRY-OR-GROUP-INDEX-REFUSAL
/// Contract: PlannedDeploymentGeometry refuses target_group_index presence mismatches, u64 extent overflow under ExtentWireWidth::SixtyFour, misaligned piece/group geometry, counter-extent overflow, and out-of-range target_group_index surfacing PieceGeometryError intact.
/// Arrange: Wrap missing target_group_index, Build with target_group_index Some(0), Build with ExtentWireWidth::SixtyFour and total_extent_bytes = u64::MAX + 1, non-power-of-two piece size, and out-of-range target_group_index.
/// Act: invoke accept_sidecar_stage_forms on each invalid planned geometry scenario.
/// Assert: each returns the exact TargetGroupIndexPresenceMismatch, PlannedExtentExceedsUint64WireWidth, or PieceGeometry refusal with intact Error::source downcast.
#[test]
fn planned_geometry_and_group_index_violations_fail_closed() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;
    let decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());
    let wrap_payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );
    let build_input = SidecarStageInputForm::BuildHeaderSidecar(build_sidecar_build_input_form(
        Default::default(),
    ));
    let build_payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(build_input),
        },
    );

    // 1. Wrap with target_group_index = None
    let wrap_missing_group =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    target_group_index: Some(None),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // 2. Build with target_group_index = Some(0)
    let build_unexpected_group =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(Default::default()),
            )),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    target_group_index: Some(Some(0)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // 3. Build with ExtentWireWidth::SixtyFour and extent = u64::MAX + 1
    let overflow_extent = u128::from(u64::MAX) + 1;
    let build_u64_overflow =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(SidecarBuildPlanParamsOverrides {
                    extent_wire_width: Some(ExtentWireWidth::SixtyFour),
                    ..Default::default()
                }),
            )),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    total_extent_bytes: Some(overflow_extent),
                    target_group_index: Some(None),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // 4. Non-power-of-two piece size -> PieceGeometryError
    let bad_piece_size =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    piece_size_bytes: Some(24_576),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // 5. Counter-layout extent overflow above 2^68
    let bad_counter_extent =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    total_extent_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES + 1),
                    target_group_index: Some(Some(0)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // 6. Out-of-range target_group_index (index 1 on 1-group extent)
    let oob_group_index =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    total_extent_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES)),
                    target_group_index: Some(Some(1)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // Act
    let r1 = accept_sidecar_stage_forms(&deps, wrap_missing_group, wrap_payload);
    let r2 = accept_sidecar_stage_forms(&deps, build_unexpected_group, build_payload);
    let r3 = accept_sidecar_stage_forms(&deps, build_u64_overflow, build_payload);
    let r4 = accept_sidecar_stage_forms(&deps, bad_piece_size, wrap_payload);
    let r5 = accept_sidecar_stage_forms(&deps, bad_counter_extent, wrap_payload);
    let r6 = accept_sidecar_stage_forms(&deps, oob_group_index, wrap_payload);

    // Assert
    assert_eq!(
        r1,
        Err(
            SidecarStageCompositionRefusal::TargetGroupIndexPresenceMismatch {
                operation: SidecarStageOperationKind::WrapPieceGroupKey,
                has_target_group_index: false,
            }
        )
    );
    assert_eq!(
        r2,
        Err(
            SidecarStageCompositionRefusal::TargetGroupIndexPresenceMismatch {
                operation: SidecarStageOperationKind::BuildHeaderSidecar,
                has_target_group_index: true,
            }
        )
    );
    assert_eq!(
        r3,
        Err(
            SidecarStageCompositionRefusal::PlannedExtentExceedsUint64WireWidth {
                total_extent_bytes: overflow_extent,
            }
        )
    );
    let expected_piece_err = PieceGeometryError::PieceSizeNotPowerOfTwo {
        actual_bytes: 24_576,
    };
    let err4 = r4.expect_err("non-power-of-two piece size must fail");
    assert_eq!(
        err4,
        SidecarStageCompositionRefusal::PieceGeometry(expected_piece_err.clone())
    );
    assert_eq!(
        err4.source()
            .and_then(|err| err.downcast_ref::<PieceGeometryError>()),
        Some(&expected_piece_err)
    );
    assert_eq!(
        r5,
        Err(SidecarStageCompositionRefusal::PieceGeometry(
            PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                max_addressable_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                actual_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES + 1,
            }
        ))
    );
    assert_eq!(
        r6,
        Err(SidecarStageCompositionRefusal::PieceGeometry(
            PieceGeometryError::GroupIndexOutOfRange {
                index: 1,
                group_count: 1,
            }
        ))
    );
} // planned_geometry_and_group_index_violations_fail_closed

/// Covers: IC-05, CR-06, BRANCH-PLANNED-SIDECAR-CEILING-OR-OVERFLOW-REFUSAL
/// Contract: PlannedDeploymentGeometry on full-bundle BuildHeaderSidecar refuses planned group counts exceeding max_groups_per_build, canonical sidecar objects exceeding MAX_SIDECAR_SWARM_OBJECT_BYTES (including Keyed entry overhead), and Bao outboards exceeding MAX_OUTBOARD_PAYLOAD_BYTES.
/// Arrange: BuildHeaderSidecar fixtures hitting (a) member_max_groups = 4 with 5 planned groups, (b) 14_350 C12MpCat5Asset Public groups exceeding MAX_SIDECAR_SWARM_OBJECT_BYTES, (c) 14_348 Keyed groups exceeding MAX_SIDECAR_SWARM_OBJECT_BYTES due to MIN_C12_MP_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES, (d) 14_341 C12MpCat5Asset Public groups admitted vs 14_342 groups exceeding MAX_OUTBOARD_PAYLOAD_BYTES, and (e) 14_341 Keyed groups tipping over MAX_OUTBOARD_PAYLOAD_BYTES due to the keyed verification entry.
/// Act: invoke accept_sidecar_stage_forms across all six ceiling boundaries.
/// Assert: exact PlannedGroupCountExceedsMemberCeiling, PlannedSidecarObjectExceedsByteCeiling (Public and Keyed), PlannedSidecarOutboardExceedsByteCeiling (Public and Keyed), and in-bounds Ok(14_341) results are produced.
#[test]
fn planned_sidecar_group_object_and_outboard_ceilings_fail_closed() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;
    let small_cap_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            max_groups_per_build: Some(4),
            ..Default::default()
        });
    let full_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());
    let build_plan = SidecarStagePlanParams::BuildHeaderSidecar(build_sidecar_build_plan_params(
        Default::default(),
    ));
    let build_input = SidecarStageInputForm::BuildHeaderSidecar(build_sidecar_build_input_form(
        Default::default(),
    ));
    let cap_params = build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
        stage_plan_params: Some(build_plan),
        geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
            build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                piece_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                piece_group_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                total_extent_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES) * 5),
                target_group_index: Some(None),
            }),
        )),
        ..Default::default()
    });
    let obj_params = build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
        stage_plan_params: Some(build_plan),
        geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
            build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                piece_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                piece_group_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                total_extent_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES) * 14_350),
                target_group_index: Some(None),
            }),
        )),
        ..Default::default()
    });
    let outboard_ok_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(build_plan),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    piece_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    piece_group_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    total_extent_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES) * 14_341),
                    target_group_index: Some(None),
                }),
            )),
            ..Default::default()
        });
    let outboard_over_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(build_plan),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    piece_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    piece_group_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    total_extent_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES) * 14_342),
                    target_group_index: Some(None),
                }),
            )),
            ..Default::default()
        });

    let keyed_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
    };
    let keyed_obj_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(SidecarBuildPlanParamsOverrides {
                    authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                    ..Default::default()
                }),
            )),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    piece_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    piece_group_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    total_extent_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES) * 14_348),
                    target_group_index: Some(None),
                }),
            )),
            ..Default::default()
        });
    let keyed_outboard_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(SidecarBuildPlanParamsOverrides {
                    authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                    ..Default::default()
                }),
            )),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    piece_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    piece_group_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    total_extent_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES) * 14_341),
                    target_group_index: Some(None),
                }),
            )),
            ..Default::default()
        });
    let keyed_build_payload = build_sidecar_stage_acceptance_payload(
        &full_decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::BuildHeaderSidecar(
                build_sidecar_build_input_form(SidecarBuildInputFormOverrides {
                    wrap_context_form: Some(keyed_ctx),
                    piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        extent_width: ExtentWireWidth::SixtyFour,
                    }),
                    ..Default::default()
                }),
            )),
        },
    );

    // Act
    let cap_refusal = accept_sidecar_stage_forms(
        &deps,
        cap_params,
        build_sidecar_stage_acceptance_payload(
            &small_cap_decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(build_input),
            },
        ),
    );
    let obj_refusal = accept_sidecar_stage_forms(
        &deps,
        obj_params,
        build_sidecar_stage_acceptance_payload(
            &full_decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(build_input),
            },
        ),
    );
    let keyed_obj_refusal =
        accept_sidecar_stage_forms(&deps, keyed_obj_params, keyed_build_payload);
    let outboard_ok = accept_sidecar_stage_forms(
        &deps,
        outboard_ok_params,
        build_sidecar_stage_acceptance_payload(
            &full_decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(build_input),
            },
        ),
    );
    let outboard_refusal = accept_sidecar_stage_forms(
        &deps,
        outboard_over_params,
        build_sidecar_stage_acceptance_payload(
            &full_decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(build_input),
            },
        ),
    );
    let keyed_outboard_refusal =
        accept_sidecar_stage_forms(&deps, keyed_outboard_params, keyed_build_payload);

    // Assert
    assert_eq!(
        cap_refusal,
        Err(
            SidecarStageCompositionRefusal::PlannedGroupCountExceedsMemberCeiling {
                planned_groups: 5,
                member_max_groups: 4,
            }
        )
    );
    assert_eq!(
        obj_refusal,
        Err(
            SidecarStageCompositionRefusal::PlannedSidecarObjectExceedsByteCeiling {
                planned_groups: 14_350,
                min_canonical_bytes: Some(67_115_099),
                max_object_bytes: MAX_SIDECAR_SWARM_OBJECT_BYTES,
            }
        )
    );
    assert_eq!(
        keyed_obj_refusal,
        Err(
            SidecarStageCompositionRefusal::PlannedSidecarObjectExceedsByteCeiling {
                planned_groups: 14_348,
                min_canonical_bytes: Some(67_110_406),
                max_object_bytes: MAX_SIDECAR_SWARM_OBJECT_BYTES,
            }
        )
    );
    assert_eq!(
        outboard_ok
            .expect("14_341 Public C12-MP groups must sit inside outboard ceiling")
            .computed_group_count,
        Some(14_341)
    );
    assert_eq!(
        outboard_refusal,
        Err(
            SidecarStageCompositionRefusal::PlannedSidecarOutboardExceedsByteCeiling {
                planned_groups: 14_342,
                min_outboard_bytes: None,
                max_outboard_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            }
        )
    );
    assert_eq!(
        keyed_outboard_refusal,
        Err(
            SidecarStageCompositionRefusal::PlannedSidecarOutboardExceedsByteCeiling {
                planned_groups: 14_341,
                min_outboard_bytes: None,
                max_outboard_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            }
        )
    );
} // planned_sidecar_group_object_and_outboard_ceilings_fail_closed
