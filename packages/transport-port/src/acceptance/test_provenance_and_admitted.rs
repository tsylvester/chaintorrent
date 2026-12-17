//! Unit tests for `transport-port::acceptance` pre-fold DAG provenance shape/presence/relation checks and admitted pre-fold and receipt compositions.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportFieldOrigin, TransportIdentifier, TransportInputSlot, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportSlotRelation,
    TransportStagePlanParamsOverrides, TransportVerifiedOutputForm,
    build_transport_object_target_form, build_transport_stage_plan_params,
};

use super::{
    AcceptTransportCompositionDepsOverrides, AcceptTransportCompositionFn,
    AcceptTransportCompositionParamsOverrides, AcceptTransportCompositionPayloadOverrides,
    TransportAcceptedCompositionOverrides, TransportCompositionRefusal,
    TransportDagSlotProvenanceOverrides, TransportLocatorSetProvenanceOverrides,
    TransportObjectTargetSlotFormsOverrides, TransportPieceCoverageMode,
    TransportProvenanceTokenOverrides, TransportTargetProvenanceOverrides,
    TransportVerifiedPiecesProvenanceOverrides, TransportVerifiedPiecesSlotFormsOverrides,
    accept_transport_composition, build_accept_transport_composition_deps,
    build_accept_transport_composition_params, build_accept_transport_composition_payload,
    build_transport_accepted_composition, build_transport_dag_slot_provenance,
    build_transport_locator_set_provenance, build_transport_object_target_slot_forms,
    build_transport_provenance_token, build_transport_target_provenance,
    build_transport_verified_pieces_provenance, build_transport_verified_pieces_slot_forms,
    mock_accept_transport_composition,
};

/// Covers: IC-05, SW-01, BRANCH-ACCEPT-PROVENANCE-SHAPE-OR-PRESENCE-REFUSAL, BRANCH-ACCEPT-PROVENANCE-RELATION-VIOLATION
/// Contract: accept_transport_composition enforces exact pre-fold DAG provenance identity shape, slot provenance presence/absence parity, and cross-slot root, extent, geometry, and identity lineage relations.
/// Arrange: table of target identity-lineage shape mismatches, missing/unexpected slot provenances, and cross-slot lineage disagreements across Outboard, VerifiedPieces, SwarmLocators, and CandidatePeers.
/// Act: invoke accept_transport_composition once per pre-fold DAG provenance refusal case.
/// Assert: each case returns its exact TargetIdentityProvenanceShapeMismatch, MissingSlotProvenance, UnexpectedSlotProvenance, or SlotProvenanceRelationViolation refusal.
#[test]
fn accept_transport_composition_refuses_provenance_shape_presence_and_relation_violations() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let default_target = build_transport_object_target_form(Default::default());
    let sidecar_target = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let sidecar_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(sidecar_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
    });
    let stage_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(default_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
    });
    let foreign_tok = build_transport_provenance_token(TransportProvenanceTokenOverrides {
        lineage_id: Some(99_u64),
    });
    let root_tok = build_transport_provenance_token(TransportProvenanceTokenOverrides {
        lineage_id: Some(2_u64),
    });
    let cases = [
        (
            "BRANCH-ACCEPT-PROVENANCE-SHAPE-OR-PRESENCE-REFUSAL: missing deployment_id_lineage on DeploymentCiphertext",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            target: Some(build_transport_target_provenance(
                                TransportTargetProvenanceOverrides {
                                    deployment_id_lineage: Some(None),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetIdentityProvenanceShapeMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::DeploymentCiphertext,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-SHAPE-OR-PRESENCE-REFUSAL: missing parameter_set_digest_lineage on HeaderSidecar",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(sidecar_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(sidecar_plan.expected_input_form()),
                    object_target: Some(build_transport_object_target_slot_forms(
                        TransportObjectTargetSlotFormsOverrides {
                            target_form: Some(sidecar_target),
                            ..Default::default()
                        },
                    )),
                    swarm_locator_forms: Some(Some(BTreeSet::from([sidecar_plan
                        .expected_input_form()
                        .locator_form()]))),
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides::default(),
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::TargetIdentityProvenanceShapeMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::HeaderSidecar,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-SHAPE-OR-PRESENCE-REFUSAL: missing swarm_locators provenance",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            swarm_locators: Some(None),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::MissingSlotProvenance {
                member: TransportIdentifier::Rqbit,
                slot: TransportInputSlot::SwarmLocators,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-SHAPE-OR-PRESENCE-REFUSAL: unexpected candidate_peers provenance when slot is None",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    candidate_peer_forms: Some(None),
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            candidate_peers_root_lineage: Some(Some(root_tok)),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::UnexpectedSlotProvenance {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                slot: TransportInputSlot::CandidatePeers,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-RELATION-VIOLATION: outboard root lineage disagrees with target",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(stage_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(stage_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides::default(),
                    ))),
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            outboard_root_lineage: Some(Some(foreign_tok)),
                            verified_pieces: Some(Some(
                                build_transport_verified_pieces_provenance(
                                    TransportVerifiedPiecesProvenanceOverrides::default(),
                                ),
                            )),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
                slot: TransportInputSlot::Outboard,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-RELATION-VIOLATION: verified_pieces extent lineage disagrees with target",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(stage_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(stage_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides::default(),
                    ))),
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            outboard_root_lineage: Some(Some(root_tok)),
                            verified_pieces: Some(Some(
                                build_transport_verified_pieces_provenance(
                                    TransportVerifiedPiecesProvenanceOverrides {
                                        extent_lineage: Some(foreign_tok),
                                        ..Default::default()
                                    },
                                ),
                            )),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member: TransportIdentifier::Rqbit,
                relation:
                    TransportSlotRelation::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
                slot: TransportInputSlot::VerifiedPieces,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-RELATION-VIOLATION: verified_pieces geometry lineage disagrees with target",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(stage_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(stage_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides::default(),
                    ))),
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            outboard_root_lineage: Some(Some(root_tok)),
                            verified_pieces: Some(Some(
                                build_transport_verified_pieces_provenance(
                                    TransportVerifiedPiecesProvenanceOverrides {
                                        geometry_lineage: Some(foreign_tok),
                                        ..Default::default()
                                    },
                                ),
                            )),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans,
                slot: TransportInputSlot::VerifiedPieces,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-RELATION-VIOLATION: swarm_locators deployment_id lineage disagrees with target",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            swarm_locators: Some(Some(build_transport_locator_set_provenance(
                                TransportLocatorSetProvenanceOverrides {
                                    deployment_id_lineage: Some(Some(foreign_tok)),
                                    ..Default::default()
                                },
                            ))),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndLocatorsShareScopeIdentitiesAndRoot,
                slot: TransportInputSlot::SwarmLocators,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-RELATION-VIOLATION: candidate_peers root lineage disagrees with target",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                        TransportDagSlotProvenanceOverrides {
                            candidate_peers_root_lineage: Some(Some(foreign_tok)),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndCandidatePeersShareSchemeAndRoot,
                slot: TransportInputSlot::CandidatePeers,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_transport_composition(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_transport_composition_refuses_provenance_shape_presence_and_relation_violations

/// Covers: IC-05, SW-01, BRANCH-ACCEPT-COMPOSITION-ADMITTED
/// Contract: accept_transport_composition admits aligned pre-fold (Some(dag_provenance)) and receipt (None) compositions across AcquireVerifiedPieces, TranslateRootToLocator, and StageVerifiedObjectForSeeding (including IncrementalPieceWindow and unwired optional CandidatePeers) and deterministically projects computed_output_form and output_field_inheritance.
/// Arrange: default AcquireVerifiedPieces StageExecution composition, TranslateRootToLocator InnerFamilyCall RootScopedCiphertext composition with DAG provenance, and StageVerifiedObjectForSeeding HeaderSidecar IncrementalPieceWindow receipt composition with candidate_peer_forms = None and dag_provenance = None.
/// Act: invoke accept_transport_composition across all three operations plus mock_accept_transport_composition via AcceptTransportCompositionFn.
/// Assert: each call returns Ok(TransportAcceptedComposition) matching expected member, scope, computed_output_form, and field inheritance origins.
#[test]
fn accept_transport_composition_admits_pre_fold_and_receipt_compositions_across_all_operations() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let fn_ptr: AcceptTransportCompositionFn = accept_transport_composition;
    let mock_ptr: AcceptTransportCompositionFn = mock_accept_transport_composition;

    let root_only_target = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::RootScopedCiphertext),
        ..Default::default()
    });
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(root_only_target),
        locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
        swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        peer_dial_policy: Some(None),
    });
    let root_tok = build_transport_provenance_token(TransportProvenanceTokenOverrides {
        lineage_id: Some(2_u64),
    });

    let sidecar_target = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let stage_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(sidecar_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::GlobalUnicastAdmitted)),
    });

    // Act
    let default_accepted = fn_ptr(
        &deps,
        build_accept_transport_composition_params(
            AcceptTransportCompositionParamsOverrides::default(),
        ),
        build_accept_transport_composition_payload(
            AcceptTransportCompositionPayloadOverrides::default(),
        ),
    );
    let mock_accepted = mock_ptr(
        &deps,
        build_accept_transport_composition_params(
            AcceptTransportCompositionParamsOverrides::default(),
        ),
        build_accept_transport_composition_payload(
            AcceptTransportCompositionPayloadOverrides::default(),
        ),
    );
    let translate_accepted = accept_transport_composition(
        &deps,
        build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
            holder_scope: Some(None),
            stage_plan_params: Some(translate_plan),
            execution_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        }),
        build_accept_transport_composition_payload(AcceptTransportCompositionPayloadOverrides {
            envelope_form: Some(translate_plan.expected_input_form()),
            object_target: Some(build_transport_object_target_slot_forms(
                TransportObjectTargetSlotFormsOverrides {
                    target_form: Some(root_only_target),
                    ..Default::default()
                },
            )),
            outboard_form: Some(Some(root_only_target.merkle_outboard_form())),
            verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                TransportVerifiedPiecesSlotFormsOverrides {
                    verified_slice_forms: Some(BTreeSet::from([
                        root_only_target.merkle_verified_slice_form()
                    ])),
                    coverage_mode: Some(TransportPieceCoverageMode::CompleteObjectExtent),
                },
            ))),
            swarm_locator_forms: Some(None),
            candidate_peer_forms: Some(None),
            dag_provenance: Some(Some(build_transport_dag_slot_provenance(
                TransportDagSlotProvenanceOverrides {
                    target: Some(build_transport_target_provenance(
                        TransportTargetProvenanceOverrides {
                            deployment_id_lineage: Some(None),
                            parameter_set_digest_lineage: Some(None),
                            root_lineage: Some(root_tok),
                            ..Default::default()
                        },
                    )),
                    outboard_root_lineage: Some(Some(root_tok)),
                    verified_pieces: Some(Some(build_transport_verified_pieces_provenance(
                        TransportVerifiedPiecesProvenanceOverrides {
                            root_lineage: Some(root_tok),
                            ..Default::default()
                        },
                    ))),
                    swarm_locators: Some(None),
                    candidate_peers_root_lineage: Some(None),
                },
            ))),
        }),
    )
    .expect("aligned TranslateRootToLocator InnerFamilyCall composition is admitted");
    let stage_accepted = accept_transport_composition(
        &deps,
        build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
            stage_plan_params: Some(stage_plan),
            ..Default::default()
        }),
        build_accept_transport_composition_payload(AcceptTransportCompositionPayloadOverrides {
            envelope_form: Some(stage_plan.expected_input_form()),
            object_target: Some(build_transport_object_target_slot_forms(
                TransportObjectTargetSlotFormsOverrides {
                    target_form: Some(sidecar_target),
                    ..Default::default()
                },
            )),
            outboard_form: Some(Some(sidecar_target.merkle_outboard_form())),
            verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                TransportVerifiedPiecesSlotFormsOverrides {
                    verified_slice_forms: Some(BTreeSet::from([
                        sidecar_target.merkle_verified_slice_form()
                    ])),
                    coverage_mode: Some(TransportPieceCoverageMode::IncrementalPieceWindow),
                },
            ))),
            swarm_locator_forms: Some(Some(BTreeSet::from([stage_plan
                .expected_input_form()
                .locator_form()]))),
            candidate_peer_forms: Some(None),
            dag_provenance: Some(None),
        }),
    )
    .expect(
        "receipt-mode StageVerifiedObjectForSeeding IncrementalPieceWindow composition is admitted",
    );

    // Assert
    let expected_default =
        build_transport_accepted_composition(TransportAcceptedCompositionOverrides::default());
    assert_eq!(default_accepted, Ok(expected_default));
    assert_eq!(mock_accepted, Ok(expected_default));
    assert_eq!(
        translate_accepted.execution_scope,
        IdempotencyScopeKind::InnerFamilyCall
    );
    assert!(matches!(
        translate_accepted.computed_output_form,
        TransportVerifiedOutputForm::LocatorTranslation(_)
    ));
    assert_eq!(
        translate_accepted
            .output_field_inheritance
            .locator_kind_origin,
        TransportFieldOrigin::StagePlanParams
    );
    assert_eq!(
        stage_accepted.computed_output_form,
        TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form: sidecar_target,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        }
    );
    assert_eq!(
        stage_accepted.output_field_inheritance.locator_kind_origin,
        TransportFieldOrigin::InputSlot(TransportInputSlot::SwarmLocators)
    );
} // accept_transport_composition_admits_pre_fold_and_receipt_compositions_across_all_operations
