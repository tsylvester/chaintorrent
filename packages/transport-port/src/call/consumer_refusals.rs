//! Unaccepted form-descriptor, holder-scope, execution-scope, unselected-identifier, and envelope-form refusal verification helpers for [`super::run_transport_consumer_contract`] (`SW-01`).

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
};

use crate::acceptance::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload, accept_transport_composition,
};
use crate::declaration::{
    TransportDeclaration, TransportExecutionContext, TransportFormSampleParams,
    TransportHolderScope, TransportIdentifier, TransportObjectKind, TransportObjectTargetForm,
    TransportOperationKind, TransportPeerDialPolicy, TransportStagePlanParams,
    TransportStagePlanParamsConstructorParams, TransportTransferEnvelope,
    TransportTransferEnvelopeForm, arb_transport_transfer_envelope_for_form,
};
use crate::error::TransportDisposition;

use super::call_transport;
use super::contract_fixtures::{
    build_stage_pre_fold_acceptance_payload, draw_seeded_envelopes, increment_checked_counter,
    is_stage_admitted_by_declaration_and_scope,
};
use super::interface::{TransportCallDeps, TransportCallParams, TransportCallPayload};
use super::interface_contract::{
    InternalContractCountReturn, InternalContractUnitReturn, TransportContractPhase,
    TransportContractViolation,
};

pub(super) async fn expect_value_refusal_on_call(
    call_deps: &TransportCallDeps,
    identifier: TransportIdentifier,
    stage_plan_params: TransportStagePlanParams,
    execution_context: TransportExecutionContext,
    envelope: TransportTransferEnvelope,
    phase: TransportContractPhase,
) -> InternalContractUnitReturn {
    match call_transport(
        call_deps,
        TransportCallParams {
            identifier,
            plan_params: stage_plan_params,
        },
        TransportCallPayload {
            execution_context,
            envelope,
        },
    )
    .await
    {
        Ok(output) => Err(TransportContractViolation::InvalidPayloadAcceptedByPort {
            phase,
            stage_plan_params: Box::new(stage_plan_params),
            output_form: output.form(),
        }),
        Err(error) => {
            let actual_disposition = error.disposition();
            if actual_disposition != TransportDisposition::ValueRefusal {
                return Err(TransportContractViolation::WrongRefusalDisposition {
                    phase,
                    expected_disposition: TransportDisposition::ValueRefusal,
                    actual_disposition,
                    error: Box::new(error),
                });
            }
            Ok(())
        }
    }
}

fn expect_unaccepted_composition_refused(
    identifier: TransportIdentifier,
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    stage_plan_params: TransportStagePlanParams,
    execution_scope: IdempotencyScopeKind,
    payload: AcceptTransportCompositionPayload,
) -> InternalContractUnitReturn {
    match accept_transport_composition(
        &AcceptTransportCompositionDeps,
        AcceptTransportCompositionParams {
            declaration: declaration.clone(),
            holder_scope: holder_scope.cloned(),
            stage_plan_params,
            execution_scope,
        },
        payload,
    ) {
        Ok(accepted) => Err(TransportContractViolation::UnacceptedCompositionPermitted {
            phase: TransportContractPhase::ConsumerUnacceptedFormRefusal,
            identifier,
            accepted: Box::new(accepted),
        }),
        Err(_) => Ok(()),
    }
}

pub(super) struct ConsumerRefusalContext<'a> {
    pub(super) call_deps: &'a TransportCallDeps,
    pub(super) identifier: TransportIdentifier,
    pub(super) declaration: &'a TransportDeclaration,
    pub(super) holder_scope: Option<&'a TransportHolderScope>,
    pub(super) execution_context: TransportExecutionContext,
    pub(super) sample_params: TransportFormSampleParams,
}

fn collect_representative_unaccepted_plans(
    declaration: &TransportDeclaration,
    holder_scope: Option<&TransportHolderScope>,
    base_plan: TransportStagePlanParams,
) -> Vec<TransportStagePlanParams> {
    let mut plans = Vec::new();
    let base_target = base_plan.target_form();
    let base_op = base_plan.operation_kind();
    let base_loc = base_plan.locator_kind();
    let base_codec = base_plan.swarm_codec_kind();
    let base_pol = base_plan.peer_dial_policy();

    let mut try_push = |operation_kind: TransportOperationKind,
                        target_form: TransportObjectTargetForm,
                        locator_kind: SwarmLocatorKind,
                        swarm_codec_kind: SwarmCodecKind,
                        peer_dial_policy: Option<CandidatePeerPolicy>| {
        if let Ok(plan) =
            TransportStagePlanParams::try_new(TransportStagePlanParamsConstructorParams {
                operation_kind,
                target_form,
                locator_kind,
                swarm_codec_kind,
                peer_dial_policy,
            })
            && !is_stage_admitted_by_declaration_and_scope(declaration, holder_scope, plan)
            && !plans.contains(&plan)
        {
            plans.push(plan);
        }
    };

    for object_kind in TransportObjectKind::ALL {
        try_push(
            base_op,
            TransportObjectTargetForm {
                object_kind,
                ..base_target
            },
            base_loc,
            base_codec,
            base_pol,
        );
    }
    for commitment_scheme_id in CommitmentSchemeId::ALL {
        try_push(
            base_op,
            TransportObjectTargetForm {
                commitment_scheme_id,
                ..base_target
            },
            base_loc,
            base_codec,
            base_pol,
        );
    }
    for merkle_codec_kind in MerkleCodecKind::ALL {
        try_push(
            base_op,
            TransportObjectTargetForm {
                merkle_codec_kind,
                ..base_target
            },
            base_loc,
            base_codec,
            base_pol,
        );
    }
    for geometry_form in PieceGeometryForm::ALL {
        try_push(
            base_op,
            TransportObjectTargetForm {
                geometry_form,
                ..base_target
            },
            base_loc,
            base_codec,
            base_pol,
        );
    }
    for locator_kind in SwarmLocatorKind::ALL {
        try_push(base_op, base_target, locator_kind, base_codec, base_pol);
    }
    for swarm_codec_kind in SwarmCodecKind::ALL {
        try_push(base_op, base_target, base_loc, swarm_codec_kind, base_pol);
    }
    for op in TransportOperationKind::ALL {
        if op.uses_network_peers() {
            for pol in TransportPeerDialPolicy::ALL {
                try_push(
                    op,
                    base_target,
                    base_loc,
                    base_codec,
                    Some(pol.into_candidate_peer_policy()),
                );
            }
        } else {
            try_push(op, base_target, base_loc, base_codec, None);
        }
    }

    plans
}

pub(super) async fn verify_unaccepted_forms_and_scopes(
    ctx: &ConsumerRefusalContext<'_>,
    base_plan: TransportStagePlanParams,
    base_sample: &TransportTransferEnvelope,
) -> InternalContractCountReturn {
    let phase = TransportContractPhase::ConsumerUnacceptedFormRefusal;
    let base_payload = build_stage_pre_fold_acceptance_payload(base_plan)?;
    let mut verified_count: usize = 0;

    for bad_scope in [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ] {
        expect_unaccepted_composition_refused(
            ctx.identifier,
            ctx.declaration,
            ctx.holder_scope,
            base_plan,
            bad_scope,
            base_payload.clone(),
        )?;
        verified_count = increment_checked_counter(verified_count, phase)?;
    }

    let mut wrong_dep_payload = base_payload.clone();
    wrong_dep_payload.object_target.deployment_id_form =
        match base_payload.object_target.deployment_id_form {
            Some(_) => None,
            None => Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        };
    let mut wrong_param_payload = base_payload.clone();
    wrong_param_payload.object_target.parameter_set_digest_form =
        match base_payload.object_target.parameter_set_digest_form {
            Some(_) => None,
            None => Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        };
    let mut wrong_root_payload = base_payload.clone();
    wrong_root_payload.object_target.object_root_form = MerkleRootForm::PlaintextAbsent {
        codec_kind: base_plan.target_form().merkle_codec_kind,
    };

    let alt_geom = if base_plan.target_form().geometry_form == PieceGeometryForm::ALL[0] {
        PieceGeometryForm::ALL[1]
    } else {
        PieceGeometryForm::ALL[0]
    };
    let mut wrong_geom_payload = base_payload.clone();
    wrong_geom_payload.object_target.piece_geometry_form = alt_geom;

    let alt_target_form = if base_plan.target_form() == TransportObjectTargetForm::ALL[0] {
        TransportObjectTargetForm::ALL[1]
    } else {
        TransportObjectTargetForm::ALL[0]
    };
    let mut wrong_target_payload = base_payload.clone();
    wrong_target_payload.object_target.target_form = alt_target_form;

    let mismatched_envelope_form = match base_plan.operation_kind() {
        TransportOperationKind::TranslateRootToLocator => {
            TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                target_form: base_plan.target_form(),
                accepted_locator_kind: base_plan.locator_kind(),
                swarm_codec_kind: base_plan.swarm_codec_kind(),
                candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            }
        }
        TransportOperationKind::AcquireVerifiedPieces
        | TransportOperationKind::StageVerifiedObjectForSeeding => {
            TransportTransferEnvelopeForm::TranslateRootToLocator {
                target_form: base_plan.target_form(),
                emitted_locator_kind: base_plan.locator_kind(),
                emitted_swarm_codec_kind: base_plan.swarm_codec_kind(),
            }
        }
    };
    let mut wrong_env_payload = base_payload.clone();
    wrong_env_payload.envelope_form = mismatched_envelope_form;

    let mut mutated_payloads = vec![
        wrong_dep_payload,
        wrong_param_payload,
        wrong_root_payload,
        wrong_geom_payload,
        wrong_target_payload,
        wrong_env_payload,
    ];

    if base_plan.operation_kind().uses_network_peers() {
        let mut unfiltered_peer_payload = base_payload.clone();
        unfiltered_peer_payload.candidate_peer_forms =
            Some(BTreeSet::from([CandidatePeerForm::ObservedUnfiltered {
                scheme_id: base_plan.target_form().commitment_scheme_id,
                codec_kind: base_plan.swarm_codec_kind(),
            }]));
        mutated_payloads.push(unfiltered_peer_payload);

        let expected_loc_form = base_plan.expected_input_form().locator_form();
        for loc_form in SwarmLocatorForm::ALL {
            if loc_form != expected_loc_form {
                let mut bad_loc_payload = base_payload.clone();
                bad_loc_payload.swarm_locator_forms = Some(BTreeSet::from([loc_form]));
                mutated_payloads.push(bad_loc_payload);
                break;
            }
        }
    } else {
        let mut bad_ob_payload = base_payload.clone();
        bad_ob_payload.outboard_form = Some(MerkleOutboardForm::PlaintextPublic {
            codec_kind: base_plan.target_form().merkle_codec_kind,
        });
        mutated_payloads.push(bad_ob_payload);

        if let Some(ref mut vp) = base_payload.clone().verified_pieces {
            let mut bad_slice_payload = base_payload.clone();
            let mut bad_vp = vp.clone();
            bad_vp.verified_slice_forms =
                BTreeSet::from([MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: base_plan.target_form().merkle_codec_kind,
                }]);
            bad_slice_payload.verified_pieces = Some(bad_vp);
            mutated_payloads.push(bad_slice_payload);
        }
    }

    for mutated in mutated_payloads {
        expect_unaccepted_composition_refused(
            ctx.identifier,
            ctx.declaration,
            ctx.holder_scope,
            base_plan,
            IdempotencyScopeKind::StageExecution,
            mutated,
        )?;
        verified_count = increment_checked_counter(verified_count, phase)?;
    }

    let unaccepted_plans =
        collect_representative_unaccepted_plans(ctx.declaration, ctx.holder_scope, base_plan);
    for (idx, unaccepted_plan) in unaccepted_plans.into_iter().enumerate() {
        let unaccepted_payload = build_stage_pre_fold_acceptance_payload(unaccepted_plan)?;
        expect_unaccepted_composition_refused(
            ctx.identifier,
            ctx.declaration,
            ctx.holder_scope,
            unaccepted_plan,
            IdempotencyScopeKind::StageExecution,
            unaccepted_payload,
        )?;
        verified_count = increment_checked_counter(verified_count, phase)?;

        let salt = u8::try_from(idx & 0xFF_usize).unwrap_or(0xA1_u8);
        let drawn = draw_seeded_envelopes(
            arb_transport_transfer_envelope_for_form(unaccepted_plan.expected_input_form()),
            ctx.sample_params.seed,
            salt,
            1,
        );
        for env in drawn {
            expect_value_refusal_on_call(
                ctx.call_deps,
                ctx.identifier,
                unaccepted_plan,
                ctx.execution_context,
                env,
                phase,
            )
            .await?;
            verified_count = increment_checked_counter(verified_count, phase)?;
        }
    }

    let empty_deps = TransportCallDeps {
        members: BTreeMap::new(),
    };
    expect_value_refusal_on_call(
        &empty_deps,
        ctx.identifier,
        base_plan,
        ctx.execution_context,
        base_sample.clone(),
        phase,
    )
    .await?;
    verified_count = increment_checked_counter(verified_count, phase)?;

    let mismatch_samples = draw_seeded_envelopes(
        arb_transport_transfer_envelope_for_form(mismatched_envelope_form),
        ctx.sample_params.seed,
        0xE7_u8,
        1,
    );
    for mismatched_env in mismatch_samples {
        expect_value_refusal_on_call(
            ctx.call_deps,
            ctx.identifier,
            base_plan,
            ctx.execution_context,
            mismatched_env,
            phase,
        )
        .await?;
        verified_count = increment_checked_counter(verified_count, phase)?;
    }

    Ok(verified_count)
}
