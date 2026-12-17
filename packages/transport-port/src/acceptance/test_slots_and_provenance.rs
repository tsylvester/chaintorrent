//! Unit tests for `transport-port::acceptance` input-slot presence, empty descriptor sets, and slot form/coverage checks.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleVerifiedSliceForm,
};
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorScope,
};

use crate::declaration::{
    TransportIdentifier, TransportInputSlot, TransportOperationKind, TransportSlotRelation,
    TransportStagePlanParamsOverrides, build_transport_object_target_form,
    build_transport_stage_plan_params,
};

use super::{
    AcceptTransportCompositionDepsOverrides, AcceptTransportCompositionParamsOverrides,
    AcceptTransportCompositionPayloadOverrides, TransportCompositionRefusal,
    TransportPieceCoverageMode, TransportVerifiedPiecesSlotFormsOverrides,
    accept_transport_composition, build_accept_transport_composition_deps,
    build_accept_transport_composition_params, build_accept_transport_composition_payload,
    build_transport_verified_pieces_slot_forms,
};

/// Covers: IC-05, BRANCH-ACCEPT-MISSING-REQUIRED-SLOT, BRANCH-ACCEPT-UNEXPECTED-SLOT-FOR-OPERATION, BRANCH-ACCEPT-EMPTY-SLOT-DESCRIPTOR-SET
/// Contract: accept_transport_composition refuses missing required slots, unexpected extraneous slots for the selected operation, and empty BTreeSet form-descriptor sets including Some(BTreeSet::new()) on CandidatePeers.
/// Arrange: table of missing, extraneous, and empty-BTreeSet slot payloads across TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding.
/// Act: invoke accept_transport_composition once per slot-presence or empty-set case.
/// Assert: each case returns its exact MissingRequiredInputSlot, UnexpectedInputSlotForOperation, or EmptySlotFormDescriptorSet refusal.
#[test]
fn accept_transport_composition_refuses_missing_unexpected_and_empty_input_slots() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let default_target = build_transport_object_target_form(Default::default());
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(default_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(None),
    });
    let stage_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(default_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
    });
    let cases = [
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT: missing outboard on TranslateRootToLocator",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(translate_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(translate_plan.expected_input_form()),
                    outboard_form: Some(None),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides::default(),
                    ))),
                    swarm_locator_forms: Some(None),
                    candidate_peer_forms: Some(None),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::MissingRequiredInputSlot {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::TranslateRootToLocator,
                slot: TransportInputSlot::Outboard,
            },
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT: missing verified_pieces on StageVerifiedObjectForSeeding",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(stage_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(stage_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(None),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::MissingRequiredInputSlot {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::StageVerifiedObjectForSeeding,
                slot: TransportInputSlot::VerifiedPieces,
            },
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT: missing swarm_locators on AcquireVerifiedPieces",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    swarm_locator_forms: Some(None),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::MissingRequiredInputSlot {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                slot: TransportInputSlot::SwarmLocators,
            },
        ),
        (
            "BRANCH-ACCEPT-UNEXPECTED-SLOT-FOR-OPERATION: outboard on AcquireVerifiedPieces",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                slot: TransportInputSlot::Outboard,
            },
        ),
        (
            "BRANCH-ACCEPT-UNEXPECTED-SLOT-FOR-OPERATION: candidate_peers on TranslateRootToLocator",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(translate_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(translate_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides::default(),
                    ))),
                    swarm_locator_forms: Some(None),
                    candidate_peer_forms: Some(Some(BTreeSet::from([
                        CandidatePeerForm::LocalNetworkAdmitted {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::FieldFrame,
                        },
                    ]))),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::TranslateRootToLocator,
                slot: TransportInputSlot::CandidatePeers,
            },
        ),
        (
            "BRANCH-ACCEPT-EMPTY-SLOT-DESCRIPTOR-SET: empty verified_slice_forms",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(translate_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(translate_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides {
                            verified_slice_forms: Some(BTreeSet::new()),
                            ..Default::default()
                        },
                    ))),
                    swarm_locator_forms: Some(None),
                    candidate_peer_forms: Some(None),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::EmptySlotFormDescriptorSet {
                member: TransportIdentifier::Rqbit,
                slot: TransportInputSlot::VerifiedPieces,
            },
        ),
        (
            "BRANCH-ACCEPT-EMPTY-SLOT-DESCRIPTOR-SET: empty swarm_locator_forms",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    swarm_locator_forms: Some(Some(BTreeSet::new())),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::EmptySlotFormDescriptorSet {
                member: TransportIdentifier::Rqbit,
                slot: TransportInputSlot::SwarmLocators,
            },
        ),
        (
            "BRANCH-ACCEPT-EMPTY-SLOT-DESCRIPTOR-SET: empty candidate_peer_forms Some(BTreeSet::new())",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    candidate_peer_forms: Some(Some(BTreeSet::new())),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::EmptySlotFormDescriptorSet {
                member: TransportIdentifier::Rqbit,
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
} // accept_transport_composition_refuses_missing_unexpected_and_empty_input_slots

/// Covers: IC-05, SW-01, BRANCH-ACCEPT-OUTBOARD-FORM-MISMATCH, BRANCH-ACCEPT-VERIFIED-SLICE-FORM-OR-COVERAGE-REFUSAL, BRANCH-ACCEPT-SWARM-LOCATOR-FORM-MISMATCH, BRANCH-ACCEPT-CANDIDATE-PEER-UNFILTERED-OR-FORM-MISMATCH
/// Contract: accept_transport_composition enforces outboard, verified-slice, complete-extent translation coverage, swarm-locator, and bogon-filtered candidate-peer form parity against stage_plan_params.
/// Arrange: table of mismatched outboard_form, mismatched verified_slice_forms, IncrementalPieceWindow on TranslateRootToLocator, mismatched swarm_locator_forms, ObservedUnfiltered candidate_peer_forms, and mismatched GlobalUnicastAdmitted candidate_peer_forms.
/// Act: invoke accept_transport_composition once per slot-form or coverage refusal case.
/// Assert: each case returns its exact OutboardFormMismatch, VerifiedSliceFormMismatch, IncompletePieceCoverageForTranslation, SwarmLocatorFormMismatch, UnfilteredCandidatePeerFormForbidden, or CandidatePeerFormMismatch refusal.
#[test]
fn accept_transport_composition_refuses_slot_form_and_coverage_mismatches() {
    // Arrange
    let deps = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let default_target = build_transport_object_target_form(Default::default());
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(default_target),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(None),
    });
    let bad_outboard = MerkleOutboardForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bad_slice = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bad_locator = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let unfiltered_peer = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mismatched_peer = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let cases = [
        (
            "BRANCH-ACCEPT-OUTBOARD-FORM-MISMATCH",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(translate_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(translate_plan.expected_input_form()),
                    outboard_form: Some(Some(bad_outboard)),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides::default(),
                    ))),
                    swarm_locator_forms: Some(None),
                    candidate_peer_forms: Some(None),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::OutboardFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
                expected_form: MerkleOutboardForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                actual_form: bad_outboard,
            },
        ),
        (
            "BRANCH-ACCEPT-VERIFIED-SLICE-FORM-OR-COVERAGE-REFUSAL: slice form mismatch",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(translate_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(translate_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides {
                            verified_slice_forms: Some(BTreeSet::from([
                                bad_slice,
                                default_target.merkle_verified_slice_form(),
                            ])),
                            ..Default::default()
                        },
                    ))),
                    swarm_locator_forms: Some(None),
                    candidate_peer_forms: Some(None),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::VerifiedSliceFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation:
                    TransportSlotRelation::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
                expected_form: MerkleVerifiedSliceForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                actual_form: bad_slice,
            },
        ),
        (
            "BRANCH-ACCEPT-VERIFIED-SLICE-FORM-OR-COVERAGE-REFUSAL: IncrementalPieceWindow on TranslateRootToLocator",
            build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
                stage_plan_params: Some(translate_plan),
                ..Default::default()
            }),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    envelope_form: Some(translate_plan.expected_input_form()),
                    outboard_form: Some(Some(default_target.merkle_outboard_form())),
                    verified_pieces: Some(Some(build_transport_verified_pieces_slot_forms(
                        TransportVerifiedPiecesSlotFormsOverrides {
                            coverage_mode: Some(TransportPieceCoverageMode::IncrementalPieceWindow),
                            ..Default::default()
                        },
                    ))),
                    swarm_locator_forms: Some(None),
                    candidate_peer_forms: Some(None),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::IncompletePieceCoverageForTranslation {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans,
                actual_coverage: TransportPieceCoverageMode::IncrementalPieceWindow,
            },
        ),
        (
            "BRANCH-ACCEPT-SWARM-LOCATOR-FORM-MISMATCH",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    swarm_locator_forms: Some(Some(BTreeSet::from([bad_locator]))),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::SwarmLocatorFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndLocatorsShareScopeIdentitiesAndRoot,
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                expected_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                actual_form: bad_locator,
            },
        ),
        (
            "BRANCH-ACCEPT-CANDIDATE-PEER-UNFILTERED-OR-FORM-MISMATCH: ObservedUnfiltered forbidden",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    candidate_peer_forms: Some(Some(BTreeSet::from([unfiltered_peer]))),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::UnfilteredCandidatePeerFormForbidden {
                member: TransportIdentifier::Rqbit,
                actual_form: unfiltered_peer,
            },
        ),
        (
            "BRANCH-ACCEPT-CANDIDATE-PEER-UNFILTERED-OR-FORM-MISMATCH: peer form policy mismatch",
            build_accept_transport_composition_params(
                AcceptTransportCompositionParamsOverrides::default(),
            ),
            build_accept_transport_composition_payload(
                AcceptTransportCompositionPayloadOverrides {
                    candidate_peer_forms: Some(Some(BTreeSet::from([mismatched_peer]))),
                    dag_provenance: Some(None),
                    ..Default::default()
                },
            ),
            TransportCompositionRefusal::CandidatePeerFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndCandidatePeersShareSchemeAndRoot,
                expected_form: CandidatePeerForm::LocalNetworkAdmitted {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                actual_form: mismatched_peer,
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
} // accept_transport_composition_refuses_slot_form_and_coverage_mismatches
