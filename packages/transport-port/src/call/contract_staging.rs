//! Companion and in-place `TranslateRootToLocator` and `StageVerifiedObjectForSeeding` async fixture preparation for [`super::run_transport_producer_contract`] and [`super::run_transport_consumer_contract`].

use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerPolicy, SwarmLocatorProduct,
};

use crate::declaration::{
    AdmittedTransportStagePlanParams, MAX_TRANSPORT_PIECE_BATCH_COUNT,
    ObjectSeedingEnvelopeConstructorParams, ObjectSeedingTransferEnvelope,
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, SwarmObjectTarget, TransportDeclaration,
    TransportDialingOperationKind, TransportExecutionContext, TransportFamilyOutput,
    TransportHolderScope, TransportIdentifier, TransportPeerDialPolicy,
    TransportStageOperationPlan, TransportStagePlanParams, TransportTransferEnvelope,
    VerifiedPieceBatchPayload,
};
use crate::port::{SharedTransportPort, TransportPortParams, TransportPortPayload};

use super::call_transport;
use super::contract_fixtures::is_stage_admitted_by_declaration_and_scope;
use super::contract_synthesis::{
    merge_seed_peer_endpoints, merge_translated_locator, synthesize_outboard_if_fits,
    synthesize_verified_payload_for_indices,
};
use super::interface::{TransportCallDeps, TransportCallParams, TransportCallPayload};
use super::interface_contract::{
    InternalContractUnitReturn, InternalPreparedEnvelopeReturn,
    InternalTranslatedLocatorOptionReturn, TransportContractPhase, TransportContractViolation,
};

pub(super) type TranslatedLocatorCache = Vec<(
    bool,
    TransportStagePlanParams,
    SwarmObjectTarget,
    SwarmLocatorProduct,
)>;

pub(super) fn lookup_cached_locator(
    cache: &TranslatedLocatorCache,
    on_peer_seed_port: bool,
    translate_plan: TransportStagePlanParams,
    target: &SwarmObjectTarget,
) -> Option<SwarmLocatorProduct> {
    cache
        .iter()
        .find(|(cached_peer, cached_plan, cached_target, _)| {
            *cached_peer == on_peer_seed_port
                && *cached_plan == translate_plan
                && cached_target == target
        })
        .map(|(_, _, _, locator)| locator.clone())
}

pub(super) fn record_cached_locator(
    cache: &mut TranslatedLocatorCache,
    on_peer_seed_port: bool,
    translate_plan: TransportStagePlanParams,
    target: &SwarmObjectTarget,
    locator: &SwarmLocatorProduct,
) {
    if lookup_cached_locator(cache, on_peer_seed_port, translate_plan, target).is_none() {
        cache.push((
            on_peer_seed_port,
            translate_plan,
            target.clone(),
            locator.clone(),
        ));
    }
}

pub(super) struct FixtureStagingInput<'a> {
    pub(super) call_deps: &'a TransportCallDeps,
    pub(super) peer_seed_port: Option<&'a SharedTransportPort>,
    pub(super) identifier: TransportIdentifier,
    pub(super) declaration: &'a TransportDeclaration,
    pub(super) holder_scope: Option<&'a TransportHolderScope>,
    pub(super) execution_context: TransportExecutionContext,
    pub(super) seed_peer_endpoints: &'a [CandidatePeerEndpoint],
    pub(super) stage_plan_params: TransportStagePlanParams,
    pub(super) envelope: TransportTransferEnvelope,
    pub(super) translated_locators: &'a mut TranslatedLocatorCache,
}

fn narrow_dial_policy(policy: Option<CandidatePeerPolicy>) -> TransportPeerDialPolicy {
    match policy {
        Some(CandidatePeerPolicy::LocalNetworkAdmitted) => {
            TransportPeerDialPolicy::LocalNetworkAdmitted
        }
        Some(
            CandidatePeerPolicy::GlobalUnicastAdmitted | CandidatePeerPolicy::ObservedUnfiltered,
        )
        | None => TransportPeerDialPolicy::GlobalUnicastAdmitted,
    }
}

async fn invoke_fixture_translate(
    call_deps: &TransportCallDeps,
    peer_seed_port: Option<&SharedTransportPort>,
    identifier: TransportIdentifier,
    execution_context: TransportExecutionContext,
    translate_plan: TransportStagePlanParams,
    envelope: TransportTransferEnvelope,
) -> InternalTranslatedLocatorOptionReturn {
    let output = match peer_seed_port {
        Some(seed_port) => seed_port
            .invoke(
                TransportPortParams {
                    plan_params: translate_plan,
                },
                TransportPortPayload {
                    execution_context,
                    envelope,
                },
            )
            .await
            .map_err(|error| TransportContractViolation::AcceptedDispatchFailed {
                phase: TransportContractPhase::FixturePreparation,
                stage_plan_params: Box::new(translate_plan),
                error: Box::new(error),
            })?,
        None => call_transport(
            call_deps,
            TransportCallParams {
                identifier,
                plan_params: translate_plan,
            },
            TransportCallPayload {
                execution_context,
                envelope,
            },
        )
        .await
        .map_err(|error| TransportContractViolation::AcceptedDispatchFailed {
            phase: TransportContractPhase::FixturePreparation,
            stage_plan_params: Box::new(translate_plan),
            error: Box::new(error),
        })?,
    };
    match output {
        TransportFamilyOutput::LocatorTranslated(translated) => {
            Ok(Some(translated.locator().clone()))
        }
        TransportFamilyOutput::VerifiedPiecesAcquired(_)
        | TransportFamilyOutput::ObjectStagedForSeeding(_) => {
            Err(TransportContractViolation::EmittedOutputFormDisagreement {
                phase: TransportContractPhase::FixturePreparation,
                expected_form: translate_plan.computed_output_form(),
                actual_form: output.form(),
            })
        }
    }
}

async fn invoke_fixture_seed(
    call_deps: &TransportCallDeps,
    peer_seed_port: Option<&SharedTransportPort>,
    identifier: TransportIdentifier,
    execution_context: TransportExecutionContext,
    seed_plan: TransportStagePlanParams,
    envelope: TransportTransferEnvelope,
) -> InternalContractUnitReturn {
    let output = match peer_seed_port {
        Some(seed_port) => seed_port
            .invoke(
                TransportPortParams {
                    plan_params: seed_plan,
                },
                TransportPortPayload {
                    execution_context,
                    envelope,
                },
            )
            .await
            .map_err(|error| TransportContractViolation::AcceptedDispatchFailed {
                phase: TransportContractPhase::FixturePreparation,
                stage_plan_params: Box::new(seed_plan),
                error: Box::new(error),
            })?,
        None => call_transport(
            call_deps,
            TransportCallParams {
                identifier,
                plan_params: seed_plan,
            },
            TransportCallPayload {
                execution_context,
                envelope,
            },
        )
        .await
        .map_err(|error| TransportContractViolation::AcceptedDispatchFailed {
            phase: TransportContractPhase::FixturePreparation,
            stage_plan_params: Box::new(seed_plan),
            error: Box::new(error),
        })?,
    };
    match output {
        TransportFamilyOutput::ObjectStagedForSeeding(_) => Ok(()),
        TransportFamilyOutput::LocatorTranslated(_)
        | TransportFamilyOutput::VerifiedPiecesAcquired(_) => {
            Err(TransportContractViolation::EmittedOutputFormDisagreement {
                phase: TransportContractPhase::FixturePreparation,
                expected_form: seed_plan.computed_output_form(),
                actual_form: output.form(),
            })
        }
    }
}

pub(super) async fn prepare_envelope_with_fixture_staging(
    input: FixtureStagingInput<'_>,
) -> InternalPreparedEnvelopeReturn {
    let computed_output_form = input.stage_plan_params.computed_output_form();
    match input.envelope {
        TransportTransferEnvelope::TranslateRootToLocator(_) => Ok(input.envelope),
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed_req) => {
            let policy = input
                .stage_plan_params
                .peer_dial_policy()
                .unwrap_or(CandidatePeerPolicy::GlobalUnicastAdmitted);
            let merged_peers = merge_seed_peer_endpoints(
                seed_req.target(),
                policy,
                input.stage_plan_params.swarm_codec_kind(),
                input.seed_peer_endpoints,
                seed_req.candidate_peers(),
            );
            let mut prepared_locators = seed_req.locators().to_vec();
            let mut locators_changed = false;
            let covers_complete_object = match seed_req.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
                    seed_req.target().piece_count() == 0
                }
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    u64::try_from(pieces.len()).ok() == Some(seed_req.target().piece_count())
                }
            };
            if input.peer_seed_port.is_some() && covers_complete_object {
                let translate_plan = TransportStagePlanParams::from_operation_plan(
                    AdmittedTransportStagePlanParams {
                        operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
                        target_form: seed_req.target().form(),
                        locator_kind: input.stage_plan_params.locator_kind(),
                        swarm_codec_kind: input.stage_plan_params.swarm_codec_kind(),
                    },
                );
                let translated_opt = if let Some(cached_loc) = lookup_cached_locator(
                    input.translated_locators,
                    true,
                    translate_plan,
                    seed_req.target(),
                ) {
                    Some(cached_loc)
                } else if let Ok(translate_env) = RootToLocatorTranslationEnvelope::try_new(
                    RootToLocatorTranslationEnvelopeConstructorParams {
                        form: translate_plan.expected_input_form(),
                        target: seed_req.target().clone(),
                        outboard: seed_req.outboard().clone(),
                        verified_payload: seed_req.verified_payload().clone(),
                        relay_hint_uri: None,
                    },
                ) {
                    let translated = invoke_fixture_translate(
                        input.call_deps,
                        input.peer_seed_port,
                        input.identifier,
                        input.execution_context,
                        translate_plan,
                        TransportTransferEnvelope::TranslateRootToLocator(translate_env),
                    )
                    .await?;
                    if let Some(ref translated_loc) = translated {
                        record_cached_locator(
                            input.translated_locators,
                            true,
                            translate_plan,
                            seed_req.target(),
                            translated_loc,
                        );
                    }
                    translated
                } else {
                    None
                };
                if let Some(translated_loc) = translated_opt {
                    let next_locators =
                        merge_translated_locator(translated_loc, &prepared_locators);
                    if next_locators != prepared_locators {
                        prepared_locators = next_locators;
                        locators_changed = true;
                    }
                }
            }
            if !locators_changed && merged_peers.as_slice() == seed_req.candidate_peers() {
                return Ok(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                    seed_req,
                ));
            }
            let rebuilt =
                ObjectSeedingTransferEnvelope::try_new(ObjectSeedingEnvelopeConstructorParams {
                    form: seed_req.form(),
                    target: seed_req.target().clone(),
                    locators: prepared_locators,
                    outboard: seed_req.outboard().clone(),
                    verified_payload: seed_req.verified_payload().clone(),
                    candidate_peers: merged_peers,
                })
                .map_err(|error| {
                    TransportContractViolation::OutputConformanceRejected {
                        phase: TransportContractPhase::FixturePreparation,
                        output_form: computed_output_form,
                        error: Box::new(error),
                    }
                })?;
            Ok(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                rebuilt,
            ))
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(acq_req) => {
            let policy = input
                .stage_plan_params
                .peer_dial_policy()
                .unwrap_or(CandidatePeerPolicy::GlobalUnicastAdmitted);
            let merged_peers = merge_seed_peer_endpoints(
                acq_req.target(),
                policy,
                input.stage_plan_params.swarm_codec_kind(),
                input.seed_peer_endpoints,
                acq_req.candidate_peers(),
            );
            let mut prepared_locators = acq_req.locators().to_vec();
            let mut locators_changed = false;

            let translate_plan =
                TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
                    operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
                    target_form: acq_req.target().form(),
                    locator_kind: input.stage_plan_params.locator_kind(),
                    swarm_codec_kind: input.stage_plan_params.swarm_codec_kind(),
                });
            let seed_plan =
                TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
                    operation_plan: TransportStageOperationPlan::Dialing {
                        operation_kind:
                            TransportDialingOperationKind::StageVerifiedObjectForSeeding,
                        peer_dial_policy: narrow_dial_policy(
                            input.stage_plan_params.peer_dial_policy(),
                        ),
                    },
                    target_form: acq_req.target().form(),
                    locator_kind: input.stage_plan_params.locator_kind(),
                    swarm_codec_kind: input.stage_plan_params.swarm_codec_kind(),
                });
            let max_batch_u64 = u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT).unwrap_or(1_024_u64);
            let can_translate = acq_req.target().piece_count() <= max_batch_u64
                && (input.peer_seed_port.is_some()
                    || is_stage_admitted_by_declaration_and_scope(
                        input.declaration,
                        input.holder_scope,
                        translate_plan,
                    ));
            let can_seed = input.peer_seed_port.is_some()
                || is_stage_admitted_by_declaration_and_scope(
                    input.declaration,
                    input.holder_scope,
                    seed_plan,
                );
            let on_peer_seed_port = input.peer_seed_port.is_some();
            let cached_translated_locator = if can_translate {
                lookup_cached_locator(
                    input.translated_locators,
                    on_peer_seed_port,
                    translate_plan,
                    acq_req.target(),
                )
            } else {
                None
            };
            let needs_translate = can_translate && cached_translated_locator.is_none();

            if let Some(cached_loc) = cached_translated_locator {
                let next_locators = merge_translated_locator(cached_loc, &prepared_locators);
                if next_locators != prepared_locators {
                    prepared_locators = next_locators;
                    locators_changed = true;
                }
            }

            if (needs_translate || can_seed)
                && let Some(outboard) =
                    synthesize_outboard_if_fits(acq_req.target(), computed_output_form)?
            {
                if needs_translate {
                    let complete_payload = synthesize_verified_payload_for_indices(
                        acq_req.target(),
                        None,
                        computed_output_form,
                    )?;
                    let (translate_outboard, seed_outboard, translate_payload, seed_payload) =
                        if can_seed {
                            (
                                outboard.clone(),
                                Some(outboard),
                                complete_payload.clone(),
                                Some(complete_payload),
                            )
                        } else {
                            (outboard, None, complete_payload, None)
                        };
                    let translate_env = RootToLocatorTranslationEnvelope::try_new(
                        RootToLocatorTranslationEnvelopeConstructorParams {
                            form: translate_plan.expected_input_form(),
                            target: acq_req.target().clone(),
                            outboard: translate_outboard,
                            verified_payload: translate_payload,
                            relay_hint_uri: None,
                        },
                    )
                    .map_err(|error| {
                        TransportContractViolation::OutputConformanceRejected {
                            phase: TransportContractPhase::FixturePreparation,
                            output_form: computed_output_form,
                            error: Box::new(error),
                        }
                    })?;
                    if let Some(translated_loc) = invoke_fixture_translate(
                        input.call_deps,
                        input.peer_seed_port,
                        input.identifier,
                        input.execution_context,
                        translate_plan,
                        TransportTransferEnvelope::TranslateRootToLocator(translate_env),
                    )
                    .await?
                    {
                        record_cached_locator(
                            input.translated_locators,
                            on_peer_seed_port,
                            translate_plan,
                            acq_req.target(),
                            &translated_loc,
                        );
                        let next_locators =
                            merge_translated_locator(translated_loc, &prepared_locators);
                        if next_locators != prepared_locators {
                            prepared_locators = next_locators;
                            locators_changed = true;
                        }
                    }
                    if let (Some(seed_outboard), Some(seed_payload)) = (seed_outboard, seed_payload)
                    {
                        let seed_env = ObjectSeedingTransferEnvelope::try_new(
                            ObjectSeedingEnvelopeConstructorParams {
                                form: seed_plan.expected_input_form(),
                                target: acq_req.target().clone(),
                                locators: prepared_locators.clone(),
                                outboard: seed_outboard,
                                verified_payload: seed_payload,
                                candidate_peers: merged_peers.clone(),
                            },
                        )
                        .map_err(|error| {
                            TransportContractViolation::OutputConformanceRejected {
                                phase: TransportContractPhase::FixturePreparation,
                                output_form: computed_output_form,
                                error: Box::new(error),
                            }
                        })?;
                        invoke_fixture_seed(
                            input.call_deps,
                            input.peer_seed_port,
                            input.identifier,
                            input.execution_context,
                            seed_plan,
                            TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed_env),
                        )
                        .await?;
                    }
                } else if can_seed {
                    let selected_indices = if can_translate {
                        None
                    } else {
                        match acq_req.selection() {
                            PieceAcquisitionSelection::EmptyObjectRootLeaf => None,
                            PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                                Some(piece_indices.as_slice())
                            }
                        }
                    };
                    let seed_payload = synthesize_verified_payload_for_indices(
                        acq_req.target(),
                        selected_indices,
                        computed_output_form,
                    )?;
                    let seed_env = ObjectSeedingTransferEnvelope::try_new(
                        ObjectSeedingEnvelopeConstructorParams {
                            form: seed_plan.expected_input_form(),
                            target: acq_req.target().clone(),
                            locators: prepared_locators.clone(),
                            outboard,
                            verified_payload: seed_payload,
                            candidate_peers: merged_peers.clone(),
                        },
                    )
                    .map_err(|error| {
                        TransportContractViolation::OutputConformanceRejected {
                            phase: TransportContractPhase::FixturePreparation,
                            output_form: computed_output_form,
                            error: Box::new(error),
                        }
                    })?;
                    invoke_fixture_seed(
                        input.call_deps,
                        input.peer_seed_port,
                        input.identifier,
                        input.execution_context,
                        seed_plan,
                        TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed_env),
                    )
                    .await?;
                }
            }

            if !locators_changed && merged_peers.as_slice() == acq_req.candidate_peers() {
                return Ok(TransportTransferEnvelope::AcquireVerifiedPieces(acq_req));
            }
            let rebuilt = PieceAcquisitionTransferEnvelope::try_new(
                PieceAcquisitionEnvelopeConstructorParams {
                    form: acq_req.form(),
                    target: acq_req.target().clone(),
                    locators: prepared_locators,
                    selection: acq_req.selection().clone(),
                    candidate_peers: merged_peers,
                },
            )
            .map_err(|error| {
                TransportContractViolation::OutputConformanceRejected {
                    phase: TransportContractPhase::FixturePreparation,
                    output_form: computed_output_form,
                    error: Box::new(error),
                }
            })?;
            Ok(TransportTransferEnvelope::AcquireVerifiedPieces(rebuilt))
        }
    }
}
