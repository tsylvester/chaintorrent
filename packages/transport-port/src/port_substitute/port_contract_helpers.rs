//! Stage-matrix enumeration, pre-run acceptance checks, checked counter helpers, and companion/in-place seeder dispatch helpers for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::piece_geometry::PieceIndex;
use protocol_products::swarm_locators::{
    CandidatePeerProduct, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorProduct,
};

use crate::acceptance::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload, TransportDagSlotProvenance, TransportLocatorSetProvenance,
    TransportObjectTargetSlotForms, TransportPieceCoverageMode, TransportProvenanceToken,
    TransportProvenanceTokenConstructorParams, TransportTargetProvenance,
    TransportVerifiedPiecesProvenance, TransportVerifiedPiecesSlotForms,
    accept_transport_composition,
};
use crate::call::{TransportCallDeps, TransportCallParams, TransportCallPayload, call_transport};
use crate::declaration::{
    AdmittedTransportStagePlanParams, ObjectSeedingEnvelopeConstructorParams,
    ObjectSeedingTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, SwarmObjectTarget, TransportDeclaration,
    TransportDeclarationError, TransportDialingOperationKind, TransportExecutionContext,
    TransportFamilyOutput, TransportHolderScope, TransportIdentifier, TransportObjectTargetForm,
    TransportOperationKind, TransportPeerDialPolicy, TransportStageOperationPlan,
    TransportStagePlanParams, TransportTransferEnvelope, ValidateTransportFamilyOutputParams,
};
use crate::port::{SharedTransportPort, TransportPortParams, TransportPortPayload};

use super::interface::{
    InternalAcceptancePayloadReturn, InternalPortContractCountReturn,
    InternalPortContractUnitReturn, InternalSeedStagingOutputReturn, InternalSwarmLocatorReturn,
    TransportPortContractPhase,
};
use super::interface_violation::TransportPortContractViolation;
use super::port_contract_synthesis::{synthesize_contract_outboard, synthesize_contract_payload};

pub(super) fn increment_phase_counter(
    counter: usize,
    phase: TransportPortContractPhase,
) -> InternalPortContractCountReturn {
    counter
        .checked_add(1)
        .ok_or(TransportPortContractViolation::CheckedCounterOverflow { phase })
}

pub(super) fn is_plan_admitted(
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

pub(super) fn collect_admitted_plans(
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
) -> Vec<TransportStagePlanParams> {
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
                            if is_plan_admitted(declaration, holder_scope, plan) {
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
                                if is_plan_admitted(declaration, holder_scope, plan) {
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
                                if is_plan_admitted(declaration, holder_scope, plan) {
                                    admitted.push(plan);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    admitted
}

fn build_pre_fold_acceptance_payload_for_phase(
    stage_plan_params: TransportStagePlanParams,
    phase: TransportPortContractPhase,
) -> InternalAcceptancePayloadReturn {
    let mk_tok = |lineage_id: u64| {
        TransportProvenanceToken::try_new(TransportProvenanceTokenConstructorParams { lineage_id })
            .map_err(
                |refusal| TransportPortContractViolation::AcceptanceRejectedAdmittedPortForm {
                    phase,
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

pub(super) fn check_phase_acceptance(
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    stage_plan_params: TransportStagePlanParams,
    execution_scope: IdempotencyScopeKind,
    phase: TransportPortContractPhase,
) -> InternalPortContractUnitReturn {
    let payload = build_pre_fold_acceptance_payload_for_phase(stage_plan_params, phase)?;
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
        |refusal| TransportPortContractViolation::AcceptanceRejectedAdmittedPortForm {
            phase,
            stage_plan_params: Box::new(stage_plan_params),
            refusal: Box::new(refusal),
        },
    )
}

pub(super) struct TranslateInvokeInput<'a> {
    pub(super) call_deps: &'a TransportCallDeps,
    pub(super) peer_seed_port: Option<&'a SharedTransportPort>,
    pub(super) identifier: TransportIdentifier,
    pub(super) execution_context: TransportExecutionContext,
    pub(super) translate_plan: TransportStagePlanParams,
    pub(super) target: &'a SwarmObjectTarget,
    pub(super) payload_fill_seed: u8,
    pub(super) relay_hint_uri: Option<String>,
    pub(super) phase: TransportPortContractPhase,
}

pub(super) async fn invoke_seeder_or_subject_translate(
    input: TranslateInvokeInput<'_>,
) -> InternalSwarmLocatorReturn {
    let outboard = synthesize_contract_outboard(input.target, input.phase)?;
    let verified_payload =
        synthesize_contract_payload(input.target, None, input.payload_fill_seed, input.phase)?;
    let translate_req = RootToLocatorTranslationEnvelope::try_new(
        RootToLocatorTranslationEnvelopeConstructorParams {
            form: input.translate_plan.expected_input_form(),
            target: input.target.clone(),
            outboard,
            verified_payload,
            relay_hint_uri: input.relay_hint_uri,
        },
    )
    .map_err(
        |error| TransportPortContractViolation::PortOutputValidationFailed {
            phase: input.phase,
            error: Box::new(error),
        },
    )?;
    let envelope = TransportTransferEnvelope::TranslateRootToLocator(translate_req);

    let output = match input.peer_seed_port {
        Some(seed_port) => seed_port
            .invoke(
                TransportPortParams {
                    plan_params: input.translate_plan,
                },
                TransportPortPayload {
                    execution_context: input.execution_context,
                    envelope,
                },
            )
            .await
            .map_err(
                |error| TransportPortContractViolation::PortOperationFailed {
                    phase: input.phase,
                    stage_plan_params: Box::new(input.translate_plan),
                    error: Box::new(error),
                },
            )?,
        None => call_transport(
            input.call_deps,
            TransportCallParams {
                identifier: input.identifier,
                plan_params: input.translate_plan,
            },
            TransportCallPayload {
                execution_context: input.execution_context,
                envelope,
            },
        )
        .await
        .map_err(
            |error| TransportPortContractViolation::PortOperationFailed {
                phase: input.phase,
                stage_plan_params: Box::new(input.translate_plan),
                error: Box::new(error),
            },
        )?,
    };
    let _ = output
        .validate_receipt(ValidateTransportFamilyOutputParams {
            accepted_form: input.translate_plan.computed_output_form(),
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase: input.phase,
                error: Box::new(error),
            },
        )?;
    match output {
        TransportFamilyOutput::LocatorTranslated(translated) => Ok(translated.locator().clone()),
        TransportFamilyOutput::VerifiedPiecesAcquired(_)
        | TransportFamilyOutput::ObjectStagedForSeeding(_) => {
            Err(TransportPortContractViolation::PortOutputValidationFailed {
                phase: input.phase,
                error: Box::new(TransportDeclarationError::VerifiedOutputFormMismatch {
                    expected_form: input.translate_plan.computed_output_form(),
                    actual_form: output.form(),
                }),
            })
        }
    }
}

pub(super) struct SeedInvokeInput<'a> {
    pub(super) call_deps: &'a TransportCallDeps,
    pub(super) peer_seed_port: Option<&'a SharedTransportPort>,
    pub(super) identifier: TransportIdentifier,
    pub(super) execution_context: TransportExecutionContext,
    pub(super) seed_plan: TransportStagePlanParams,
    pub(super) target: &'a SwarmObjectTarget,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) selected_indices: Option<&'a [PieceIndex]>,
    pub(super) payload_fill_seed: u8,
    pub(super) candidate_peers: Vec<CandidatePeerProduct>,
    pub(super) phase: TransportPortContractPhase,
}

pub(super) async fn invoke_seeder_or_subject_seed(
    input: SeedInvokeInput<'_>,
) -> InternalSeedStagingOutputReturn {
    let outboard = synthesize_contract_outboard(input.target, input.phase)?;
    let verified_payload = synthesize_contract_payload(
        input.target,
        input.selected_indices,
        input.payload_fill_seed,
        input.phase,
    )?;
    let seed_req = ObjectSeedingTransferEnvelope::try_new(ObjectSeedingEnvelopeConstructorParams {
        form: input.seed_plan.expected_input_form(),
        target: input.target.clone(),
        locators: input.locators,
        outboard,
        verified_payload,
        candidate_peers: input.candidate_peers,
    })
    .map_err(
        |error| TransportPortContractViolation::PortOutputValidationFailed {
            phase: input.phase,
            error: Box::new(error),
        },
    )?;
    let envelope = TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed_req);

    let output = match input.peer_seed_port {
        Some(seed_port) => seed_port
            .invoke(
                TransportPortParams {
                    plan_params: input.seed_plan,
                },
                TransportPortPayload {
                    execution_context: input.execution_context,
                    envelope,
                },
            )
            .await
            .map_err(
                |error| TransportPortContractViolation::PortOperationFailed {
                    phase: input.phase,
                    stage_plan_params: Box::new(input.seed_plan),
                    error: Box::new(error),
                },
            )?,
        None => call_transport(
            input.call_deps,
            TransportCallParams {
                identifier: input.identifier,
                plan_params: input.seed_plan,
            },
            TransportCallPayload {
                execution_context: input.execution_context,
                envelope,
            },
        )
        .await
        .map_err(
            |error| TransportPortContractViolation::PortOperationFailed {
                phase: input.phase,
                stage_plan_params: Box::new(input.seed_plan),
                error: Box::new(error),
            },
        )?,
    };
    let _ = output
        .validate_receipt(ValidateTransportFamilyOutputParams {
            accepted_form: input.seed_plan.computed_output_form(),
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase: input.phase,
                error: Box::new(error),
            },
        )?;
    match output {
        TransportFamilyOutput::ObjectStagedForSeeding(staged) => Ok(staged),
        TransportFamilyOutput::LocatorTranslated(_)
        | TransportFamilyOutput::VerifiedPiecesAcquired(_) => {
            Err(TransportPortContractViolation::PortOutputValidationFailed {
                phase: input.phase,
                error: Box::new(TransportDeclarationError::VerifiedOutputFormMismatch {
                    expected_form: input.seed_plan.computed_output_form(),
                    actual_form: output.form(),
                }),
            })
        }
    }
}
