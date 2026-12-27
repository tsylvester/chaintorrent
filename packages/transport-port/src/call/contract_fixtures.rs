//! Shared stage-matrix enumeration, pre-run acceptance payload construction, deterministic seeded sample drawing, and companion/in-place peer fixture preparation for [`super::run_transport_producer_contract`] and [`super::run_transport_consumer_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::prelude::BoxedStrategy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::MerkleVerifiedSliceForm;
use protocol_products::swarm_locators::{
    CandidatePeerProduct, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProduct,
};

use crate::acceptance::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload, TransportDagSlotProvenance, TransportLocatorSetProvenance,
    TransportObjectTargetSlotForms, TransportPieceCoverageMode, TransportProvenanceToken,
    TransportProvenanceTokenConstructorParams, TransportTargetProvenance,
    TransportVerifiedPiecesProvenance, TransportVerifiedPiecesSlotForms,
    accept_transport_composition,
};
use crate::declaration::{
    AdmittedTransportStagePlanParams, SwarmObjectIdentity, TransportDeclaration,
    TransportDialingOperationKind, TransportHolderScope, TransportIdentifier,
    TransportObjectTargetForm, TransportOperationKind, TransportPeerDialPolicy,
    TransportStageOperationPlan, TransportStagePlanParams, TransportTransferEnvelope,
    VerifiedPieceBatchPayload,
};

use super::interface_contract::{
    InternalAcceptancePayloadReturn, InternalAdmittedStagePlansReturn, InternalContractCountReturn,
    InternalContractUnitReturn, TransportContractPhase, TransportContractViolation,
};

pub(super) fn increment_checked_counter(
    counter: usize,
    phase: TransportContractPhase,
) -> InternalContractCountReturn {
    counter
        .checked_add(1)
        .ok_or(TransportContractViolation::CheckedCounterOverflow { phase })
}

pub(super) fn is_stage_admitted_by_declaration_and_scope(
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    plan_params: TransportStagePlanParams,
) -> bool {
    if let Some(scope) = holder_scope
        && !scope.permits_stage_plan_params(plan_params)
    {
        return false;
    }
    let target_form = plan_params.target_form();
    let policy_ok = match plan_params.peer_dial_policy() {
        None => !plan_params.operation_kind().uses_network_peers(),
        Some(policy) => declaration.accepted_peer_dial_policies().contains(&policy),
    };
    declaration
        .supported_operations()
        .contains(&plan_params.operation_kind())
        && declaration
            .accepted_object_kinds()
            .contains(&target_form.object_kind)
        && declaration
            .accepted_commitment_schemes()
            .contains(&target_form.commitment_scheme_id)
        && declaration
            .accepted_merkle_codecs()
            .contains(&target_form.merkle_codec_kind)
        && declaration
            .accepted_geometry_forms()
            .contains(&target_form.geometry_form)
        && declaration
            .accepted_locator_kinds()
            .contains(&plan_params.locator_kind())
        && declaration
            .accepted_swarm_codecs()
            .contains(&plan_params.swarm_codec_kind())
        && policy_ok
}

pub(super) fn collect_admitted_stage_plans(
    expected_identifier: TransportIdentifier,
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    samples_per_form: usize,
) -> InternalAdmittedStagePlansReturn {
    if declaration.identifier() != expected_identifier {
        return Err(TransportContractViolation::DeclarationIdentifierMismatch {
            expected_identifier,
            declared_identifier: declaration.identifier(),
        });
    }
    if samples_per_form == 0 {
        return Err(TransportContractViolation::ZeroSamplesPerFormConfigured {
            identifier: expected_identifier,
        });
    }

    let mut admitted = Vec::new();
    for operation_kind in TransportOperationKind::ALL {
        for target_form in TransportObjectTargetForm::ALL {
            for locator_kind in SwarmLocatorKind::ALL {
                for swarm_codec_kind in SwarmCodecKind::ALL {
                    match operation_kind {
                        TransportOperationKind::TranslateRootToLocator => {
                            let plan = TransportStagePlanParams::from_operation_plan(
                                AdmittedTransportStagePlanParams {
                                    operation_plan:
                                        TransportStageOperationPlan::TranslateRootToLocator,
                                    target_form,
                                    locator_kind,
                                    swarm_codec_kind,
                                },
                            );
                            if is_stage_admitted_by_declaration_and_scope(
                                declaration,
                                holder_scope,
                                plan,
                            ) {
                                admitted.push(plan);
                            }
                        }
                        TransportOperationKind::AcquireVerifiedPieces => {
                            for peer_dial_policy in TransportPeerDialPolicy::ALL {
                                let plan = TransportStagePlanParams::from_operation_plan(
                                    AdmittedTransportStagePlanParams {
                                        operation_plan: TransportStageOperationPlan::Dialing {
                                            operation_kind:
                                                TransportDialingOperationKind::AcquireVerifiedPieces,
                                            peer_dial_policy,
                                        },
                                        target_form,
                                        locator_kind,
                                        swarm_codec_kind,
                                    },
                                );
                                if is_stage_admitted_by_declaration_and_scope(
                                    declaration,
                                    holder_scope,
                                    plan,
                                ) {
                                    admitted.push(plan);
                                }
                            }
                        }
                        TransportOperationKind::StageVerifiedObjectForSeeding => {
                            for peer_dial_policy in TransportPeerDialPolicy::ALL {
                                let plan = TransportStagePlanParams::from_operation_plan(
                                    AdmittedTransportStagePlanParams {
                                        operation_plan: TransportStageOperationPlan::Dialing {
                                            operation_kind:
                                                TransportDialingOperationKind::StageVerifiedObjectForSeeding,
                                            peer_dial_policy,
                                        },
                                        target_form,
                                        locator_kind,
                                        swarm_codec_kind,
                                    },
                                );
                                if is_stage_admitted_by_declaration_and_scope(
                                    declaration,
                                    holder_scope,
                                    plan,
                                ) {
                                    admitted.push(plan);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if admitted.is_empty() {
        return Err(TransportContractViolation::NoAdmittedStageForms {
            identifier: expected_identifier,
        });
    }
    Ok(admitted)
}

pub(super) fn draw_seeded_envelopes(
    strategy: BoxedStrategy<TransportTransferEnvelope>,
    base_seed: [u8; 32],
    salt: u8,
    count: usize,
) -> Vec<TransportTransferEnvelope> {
    let mut salted = base_seed;
    salted[0] ^= salt;
    let cases_u32 = u32::try_from(count).unwrap_or(u32::MAX);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: cases_u32,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &salted),
    );
    let mut drawn = Vec::with_capacity(count);
    let mut idx: usize = 0;
    while idx < count {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            drawn.push(tree.current());
        }
        let Some(next_idx) = idx.checked_add(1) else {
            break;
        };
        idx = next_idx;
    }
    drawn
}

pub(super) fn build_stage_pre_fold_acceptance_payload(
    stage_plan_params: TransportStagePlanParams,
) -> InternalAcceptancePayloadReturn {
    let mk_tok = |lineage_id: u64| {
        TransportProvenanceToken::try_new(TransportProvenanceTokenConstructorParams { lineage_id })
            .map_err(
                |refusal| TransportContractViolation::AdmittedFormRejectedByAcceptance {
                    phase: TransportContractPhase::PreRunAcceptance,
                    stage_plan_params: Box::new(stage_plan_params),
                    refusal: Box::new(refusal),
                },
            )
    };
    let deploy_tok = mk_tok(1_u64)?;
    let param_tok = mk_tok(2_u64)?;
    let root_tok = mk_tok(3_u64)?;
    let extent_tok = mk_tok(4_u64)?;
    let geom_tok = mk_tok(5_u64)?;

    let target_form = stage_plan_params.target_form();
    let expected_input_form = stage_plan_params.expected_input_form();
    let deployment_id_form = target_form.deployment_id_form();
    let parameter_set_digest_form = target_form.parameter_set_digest_form();
    let dep_lineage = deployment_id_form.map(|_| deploy_tok);
    let param_lineage = parameter_set_digest_form.map(|_| param_tok);

    let object_target = TransportObjectTargetSlotForms {
        target_form,
        deployment_id_form,
        parameter_set_digest_form,
        object_root_form: target_form.merkle_root_form(),
        piece_geometry_form: target_form.geometry_form,
    };
    let target_prov = TransportTargetProvenance {
        deployment_id_lineage: dep_lineage,
        parameter_set_digest_lineage: param_lineage,
        root_lineage: root_tok,
        extent_lineage: extent_tok,
        geometry_lineage: geom_tok,
    };

    let locator_form = expected_input_form.locator_form();
    let peer_forms = expected_input_form
        .candidate_peer_form()
        .map(|pf| BTreeSet::from([pf]));

    let (outboard_form, verified_pieces, swarm_locator_forms, candidate_peer_forms, dag_provenance) =
        match stage_plan_params.operation_kind() {
            TransportOperationKind::TranslateRootToLocator => (
                Some(target_form.merkle_outboard_form()),
                Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: BTreeSet::from(
                        [target_form.merkle_verified_slice_form()],
                    ),
                    coverage_mode: TransportPieceCoverageMode::CompleteObjectExtent,
                }),
                None,
                None,
                Some(TransportDagSlotProvenance {
                    target: target_prov,
                    outboard_root_lineage: Some(root_tok),
                    verified_pieces: Some(TransportVerifiedPiecesProvenance {
                        root_lineage: root_tok,
                        extent_lineage: extent_tok,
                        geometry_lineage: geom_tok,
                    }),
                    swarm_locators: None,
                    candidate_peers_root_lineage: None,
                }),
            ),
            TransportOperationKind::AcquireVerifiedPieces => (
                None,
                None,
                Some(BTreeSet::from([locator_form])),
                peer_forms,
                Some(TransportDagSlotProvenance {
                    target: target_prov,
                    outboard_root_lineage: None,
                    verified_pieces: None,
                    swarm_locators: Some(TransportLocatorSetProvenance {
                        deployment_id_lineage: dep_lineage,
                        parameter_set_digest_lineage: param_lineage,
                        root_lineage: root_tok,
                    }),
                    candidate_peers_root_lineage: Some(root_tok),
                }),
            ),
            TransportOperationKind::StageVerifiedObjectForSeeding => (
                Some(target_form.merkle_outboard_form()),
                Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: BTreeSet::from(
                        [target_form.merkle_verified_slice_form()],
                    ),
                    coverage_mode: TransportPieceCoverageMode::CompleteObjectExtent,
                }),
                Some(BTreeSet::from([locator_form])),
                peer_forms,
                Some(TransportDagSlotProvenance {
                    target: target_prov,
                    outboard_root_lineage: Some(root_tok),
                    verified_pieces: Some(TransportVerifiedPiecesProvenance {
                        root_lineage: root_tok,
                        extent_lineage: extent_tok,
                        geometry_lineage: geom_tok,
                    }),
                    swarm_locators: Some(TransportLocatorSetProvenance {
                        deployment_id_lineage: dep_lineage,
                        parameter_set_digest_lineage: param_lineage,
                        root_lineage: root_tok,
                    }),
                    candidate_peers_root_lineage: Some(root_tok),
                }),
            ),
        };

    Ok(AcceptTransportCompositionPayload {
        envelope_form: expected_input_form,
        object_target,
        outboard_form,
        verified_pieces,
        swarm_locator_forms,
        candidate_peer_forms,
        dag_provenance,
    })
}

fn collect_verified_slice_forms(
    payload: &VerifiedPieceBatchPayload,
) -> BTreeSet<MerkleVerifiedSliceForm> {
    match payload {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice } => {
            BTreeSet::from([root_leaf_slice.form()])
        }
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            let mut forms = BTreeSet::new();
            for piece in pieces {
                for slice in piece.verified_slices() {
                    forms.insert(slice.form());
                }
            }
            forms
        }
    }
}

pub(super) fn build_envelope_pre_decode_acceptance_payload(
    envelope: &TransportTransferEnvelope,
) -> AcceptTransportCompositionPayload {
    let target = envelope.target();
    let (deployment_id_form, parameter_set_digest_form) = match target.identity() {
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            (Some(deployment_id.form_descriptor()), None)
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => (
            Some(deployment_id.form_descriptor()),
            Some(parameter_set_digest.form_descriptor()),
        ),
        SwarmObjectIdentity::RootScopedCiphertext => (None, None),
    };
    let object_target = TransportObjectTargetSlotForms {
        target_form: target.form(),
        deployment_id_form,
        parameter_set_digest_form,
        object_root_form: target.object_root_product().form(),
        piece_geometry_form: target.piece_geometry_product().form(),
    };

    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(req) => {
            let coverage_mode = match req.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
                    if target.piece_count() == 0 {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    if u64::try_from(pieces.len()).ok() == Some(target.piece_count()) {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
            };
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: Some(req.outboard().form()),
                verified_pieces: Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: collect_verified_slice_forms(req.verified_payload()),
                    coverage_mode,
                }),
                swarm_locator_forms: None,
                candidate_peer_forms: None,
                dag_provenance: None,
            }
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(req) => {
            let locator_forms: BTreeSet<SwarmLocatorForm> = req
                .locators()
                .iter()
                .map(SwarmLocatorProduct::form)
                .collect();
            let candidate_peer_forms = if req.candidate_peers().is_empty() {
                None
            } else {
                Some(
                    req.candidate_peers()
                        .iter()
                        .map(CandidatePeerProduct::form)
                        .collect(),
                )
            };
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: None,
                verified_pieces: None,
                swarm_locator_forms: Some(locator_forms),
                candidate_peer_forms,
                dag_provenance: None,
            }
        }
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
            let coverage_mode = match req.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
                    if target.piece_count() == 0 {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    if u64::try_from(pieces.len()).ok() == Some(target.piece_count()) {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
            };
            let locator_forms: BTreeSet<SwarmLocatorForm> = req
                .locators()
                .iter()
                .map(SwarmLocatorProduct::form)
                .collect();
            let candidate_peer_forms = if req.candidate_peers().is_empty() {
                None
            } else {
                Some(
                    req.candidate_peers()
                        .iter()
                        .map(CandidatePeerProduct::form)
                        .collect(),
                )
            };
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: Some(req.outboard().form()),
                verified_pieces: Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: collect_verified_slice_forms(req.verified_payload()),
                    coverage_mode,
                }),
                swarm_locator_forms: Some(locator_forms),
                candidate_peer_forms,
                dag_provenance: None,
            }
        }
    }
}

pub(super) fn check_pre_run_stage_acceptance(
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    stage_plan_params: TransportStagePlanParams,
    execution_scope: IdempotencyScopeKind,
) -> InternalContractUnitReturn {
    let payload = build_stage_pre_fold_acceptance_payload(stage_plan_params)?;
    accept_transport_composition(
        &AcceptTransportCompositionDeps,
        AcceptTransportCompositionParams {
            declaration: declaration.clone(),
            holder_scope: holder_scope.cloned(),
            stage_plan_params,
            execution_scope,
        },
        payload,
    )
    .map(|_| ())
    .map_err(
        |refusal| TransportContractViolation::AdmittedFormRejectedByAcceptance {
            phase: TransportContractPhase::PreRunAcceptance,
            stage_plan_params: Box::new(stage_plan_params),
            refusal: Box::new(refusal),
        },
    )
}

pub(super) fn check_sample_pre_decode_acceptance(
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    stage_plan_params: TransportStagePlanParams,
    execution_scope: IdempotencyScopeKind,
    envelope: &TransportTransferEnvelope,
) -> InternalContractUnitReturn {
    let payload = build_envelope_pre_decode_acceptance_payload(envelope);
    accept_transport_composition(
        &AcceptTransportCompositionDeps,
        AcceptTransportCompositionParams {
            declaration: declaration.clone(),
            holder_scope: holder_scope.cloned(),
            stage_plan_params,
            execution_scope,
        },
        payload,
    )
    .map(|_| ())
    .map_err(
        |refusal| TransportContractViolation::AdmittedFormRejectedByAcceptance {
            phase: TransportContractPhase::PreRunAcceptance,
            stage_plan_params: Box::new(stage_plan_params),
            refusal: Box::new(refusal),
        },
    )
}

pub(super) fn check_sample_pre_decode_acceptance_for_scopes(
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    stage_plan_params: TransportStagePlanParams,
    caller_scope: IdempotencyScopeKind,
    envelope: &TransportTransferEnvelope,
) -> InternalContractUnitReturn {
    let payload = build_envelope_pre_decode_acceptance_payload(envelope);
    let mut scopes = Vec::with_capacity(3);
    scopes.push(caller_scope);
    if caller_scope != IdempotencyScopeKind::StageExecution {
        scopes.push(IdempotencyScopeKind::StageExecution);
    }
    if caller_scope != IdempotencyScopeKind::InnerFamilyCall {
        scopes.push(IdempotencyScopeKind::InnerFamilyCall);
    }
    for execution_scope in scopes {
        accept_transport_composition(
            &AcceptTransportCompositionDeps,
            AcceptTransportCompositionParams {
                declaration: declaration.clone(),
                holder_scope: holder_scope.cloned(),
                stage_plan_params,
                execution_scope,
            },
            payload.clone(),
        )
        .map(|_| ())
        .map_err(|refusal| {
            TransportContractViolation::AdmittedFormRejectedByAcceptance {
                phase: TransportContractPhase::PreRunAcceptance,
                stage_plan_params: Box::new(stage_plan_params),
                refusal: Box::new(refusal),
            }
        })?;
    }
    Ok(())
}
