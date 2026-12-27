//! Unit tests for `TransportPortSubstitute::new`, `set_service_state`, `inspect_target_state` (absent target), least-authority `HolderScopeRefusal`, pre-decode acceptance refusals, and input receipt validation refusals (`SW-01`, `EC-02`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::{TransportCompositionRefusal, TransportPieceCoverageMode};
use crate::declaration::{
    RootToLocatorTranslationEnvelopeOverrides, SwarmObjectTargetOverrides,
    TransportCapabilityField, TransportDeclarationOverrides, TransportExecutionContextOverrides,
    TransportHolderScopeOverrides, TransportIdentifier, TransportInputSlot, TransportObjectKind,
    TransportOperationKind, TransportSlotRelation, TransportStagePlanParamsOverrides,
    TransportTransferEnvelope, TransportTransferEnvelopeForm,
    ValidateTransportTransferEnvelopeParamsOverrides, build_object_seeding_transfer_envelope,
    build_piece_acquisition_transfer_envelope, build_root_to_locator_translation_envelope,
    build_swarm_object_target, build_transport_declaration, build_transport_execution_context,
    build_transport_holder_scope, build_transport_stage_plan_params,
    build_validate_transport_transfer_envelope_params,
    malformed_transport_transfer_envelope_regression_fixtures,
};
use crate::error::{
    CompareInputEnvelopeFormsParams, DistinctInputEnvelopeForms, InputEnvelopeFormComparison,
    TransportDeclarationValidationRefusalParams, TransportDisposition, TransportError,
    TransportHolderScopeRefusalParams, TransportInputEnvelopeFormRefusalParams,
    TransportInputSlotCapabilityRefusalParams, TransportInterruptionReason,
    TransportReceiptBoundary, TransportRefusalDetail, TransportSlotRelationRefusalParams,
};
use crate::port::{
    ITransportPort, TransportPortParamsOverrides, TransportPortPayloadOverrides,
    build_transport_port_params, build_transport_port_payload,
};

use super::substitute_helpers::map_composition_refusal_to_transport_error;
use super::test::drive_bounded_future;
use super::{
    InspectSimulatedSwarmParamsOverrides, InspectSimulatedSwarmPayloadOverrides,
    InspectSubstituteTargetParamsOverrides, InspectSubstituteTargetPayloadOverrides,
    SetSubstituteServiceStateParamsOverrides, SetSubstituteServiceStatePayloadOverrides,
    SimulatedSwarmObjectKey, SubstituteTargetInspectionOverrides, TransportDisconnectRuleOverrides,
    TransportPortSubstitute, TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, TransportSubstituteFaultPersistence,
    TransportSubstituteServiceState, build_inspect_simulated_swarm_params,
    build_inspect_simulated_swarm_payload, build_inspect_substitute_target_params,
    build_inspect_substitute_target_payload, build_set_substitute_service_state_params,
    build_set_substitute_service_state_payload, build_substitute_target_inspection,
    build_transport_disconnect_rule, build_transport_port_substitute,
    build_transport_port_substitute_constructor_params, build_transport_simulated_swarm,
};

/// Covers: SW-01@v4, BRANCH-SUBSTITUTE-NEW-EXPLICIT-STATE, BRANCH-SUBSTITUTE-SET-SERVICE-STATE, BRANCH-SUBSTITUTE-INSPECT-TARGET-ABSENT
/// Contract: TransportPortSubstitute::new seals explicit initial service state and zero invocation count, set_service_state atomically swaps active_state and returns the prior state, and inspect_target_state reports zero staged or locally verified pieces for an absent target.
/// Arrange: an explicit DisconnectFault initial state, a TransportSimulatedSwarm, a TransportPortSubstitute constructed via TransportPortSubstitute::new, and an unstaged SwarmObjectTarget.
/// Act: inspect the absent target via inspect_target_state and replace the service state twice via set_service_state.
/// Assert: initial inspection equals the unstaged SubstituteTargetInspection with recorded_invocation_count == 0, first set_service_state returns the initial DisconnectFault, and second set_service_state returns HealthySwarm.
#[test]
fn substitute_new_set_service_state_and_absent_target_inspection_preserve_explicit_state() {
    // Arrange
    let initial_disconnect = TransportSubstituteServiceState::DisconnectFault(
        build_transport_disconnect_rule(Default::default()),
    );
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let declaration = build_transport_declaration(TransportDeclarationOverrides::default());
    let substitute =
        TransportPortSubstitute::new(build_transport_port_substitute_constructor_params(
            TransportPortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration),
                holder_scope: Some(None),
                initial_state: Some(initial_disconnect.clone()),
                simulated_swarm: Some(swarm),
            },
        ));
    let target = build_swarm_object_target(SwarmObjectTargetOverrides::default());

    // Act
    let absent_inspection = substitute.inspect_target_state(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(target.clone()),
        }),
    );
    let prior_first = substitute.set_service_state(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        build_set_substitute_service_state_payload(SetSubstituteServiceStatePayloadOverrides {
            next_state: Some(TransportSubstituteServiceState::HealthySwarm),
        }),
    );
    let prior_second = substitute.set_service_state(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        build_set_substitute_service_state_payload(SetSubstituteServiceStatePayloadOverrides {
            next_state: Some(initial_disconnect.clone()),
        }),
    );

    // Assert
    let expected_inspection =
        build_substitute_target_inspection(SubstituteTargetInspectionOverrides {
            object_key: Some(SimulatedSwarmObjectKey::from_target(&target)),
            staged_in_swarm: Some(false),
            staged_piece_count: Some(0),
            complete_object_staged: Some(false),
            registered_locators: Some(Vec::new()),
            locally_verified_piece_indices: Some(BTreeSet::new()),
            locally_verified_empty_root_leaf: Some(false),
            recorded_invocation_count: Some(0),
        });
    assert_eq!(absent_inspection, expected_inspection);
    assert_eq!(prior_first, initial_disconnect);
    assert_eq!(prior_second, TransportSubstituteServiceState::HealthySwarm);
} // substitute_new_set_service_state_and_absent_target_inspection_preserve_explicit_state

/// Covers: SW-01@v4, BRANCH-INVOKE-HOLDER-SCOPE-REFUSAL@v4
/// Contract: TransportPortSubstitute::invoke increments recorded_invocation_count and enforces least-authority TransportHolderScope across AllowedOperations, AllowedObjectKinds, AllowedLocatorKinds, and AllowedPeerDialPolicies ahead of wrapper decoding.
/// Arrange: four TransportPortSubstitute instances restricting operations, object kinds, locator kinds, and peer dial policies respectively, plus a valid AcquireVerifiedPieces payload.
/// Act: invoke each scoped substitute with a plan parameter violating its restricted holder-scope capability field and inspect recorded_invocation_count.
/// Assert: each invocation returns whole-equal Err(TransportError::holder_scope_refusal) under ValueRefusal naming the exact violated TransportCapabilityField and increments recorded_invocation_count to 1.
#[test]
fn invoke_enforces_least_authority_holder_scope_before_decoding_wrappers() {
    // Arrange
    let payload = build_transport_port_payload(Default::default());
    let key = payload.execution_context.idempotency_key;
    let target = payload.envelope.target().clone();
    let acquire_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let acquire_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(acquire_plan),
    });

    let translation_only_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::TranslateRootToLocator,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([target.form().object_kind])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::new()),
    });
    let sidecar_only_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::AcquireVerifiedPieces,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([TransportObjectKind::HeaderSidecar])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::from([
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ])),
    });
    let native_locator_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::AcquireVerifiedPieces,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([target.form().object_kind])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::MerkleStreamNative])),
        allowed_peer_dial_policies: Some(BTreeSet::from([
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ])),
    });
    let local_policy_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::AcquireVerifiedPieces,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([target.form().object_kind])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::from([
            CandidatePeerPolicy::LocalNetworkAdmitted,
        ])),
    });

    let op_sub =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(translation_only_scope)),
            ..Default::default()
        });
    let obj_sub =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(sidecar_only_scope)),
            ..Default::default()
        });
    let loc_sub =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(native_locator_scope)),
            ..Default::default()
        });
    let pol_sub =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(local_policy_scope)),
            ..Default::default()
        });

    // Act
    let op_err = drive_bounded_future(op_sub.invoke(acquire_port_params, payload.clone()))
        .expect_err("disallowed operation must refuse");
    let obj_err = drive_bounded_future(obj_sub.invoke(acquire_port_params, payload.clone()))
        .expect_err("disallowed object kind must refuse");
    let loc_err = drive_bounded_future(loc_sub.invoke(acquire_port_params, payload.clone()))
        .expect_err("disallowed locator kind must refuse");
    let pol_err = drive_bounded_future(pol_sub.invoke(acquire_port_params, payload))
        .expect_err("disallowed peer dial policy must refuse");
    let op_inspection = op_sub.inspect_target_state(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(target.clone()),
        }),
    );

    // Assert
    for (case_name, observed_err, violated_field) in [
        (
            "allowed_operations",
            op_err,
            TransportCapabilityField::AllowedOperations,
        ),
        (
            "allowed_object_kinds",
            obj_err,
            TransportCapabilityField::AllowedObjectKinds,
        ),
        (
            "allowed_locator_kinds",
            loc_err,
            TransportCapabilityField::AllowedLocatorKinds,
        ),
        (
            "allowed_peer_dial_policies",
            pol_err,
            TransportCapabilityField::AllowedPeerDialPolicies,
        ),
    ] {
        assert_eq!(
            observed_err,
            TransportError::holder_scope_refusal(TransportHolderScopeRefusalParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(key),
                violated_field,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                object_kind: target.form().object_kind,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                peer_dial_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
            }),
            "case: {case_name}"
        );
    }
    assert_eq!(op_inspection.recorded_invocation_count, 1);
} // invoke_enforces_least_authority_holder_scope_before_decoding_wrappers

/// Covers: SW-01@v4, EC-02@v4, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSAL@v4, BRANCH-INVOKE-INPUT-RECEIPT-VALIDATION-REFUSAL@v4
/// Contract: TransportPortSubstitute::invoke maps pre-decode accept_transport_composition refusals into input_envelope_form_refusal, slot_relation_refusal, or input_slot_capability_refusal ahead of wrapper decoding while deferring empty-vector count bounds and malformed encodings to validate_receipt at TransportReceiptBoundary::InputEnvelope.
/// Arrange: a BitTorrentV1-only TransportPortSubstitute, a mismatched TranslateRootToLocator envelope under AcquireVerifiedPieces plan parameters, an IncompletePieceCoverageForTranslation composition refusal, a SagaRun execution context, and malformed regression fixtures whose outer form matches their dispatch plan.
/// Act: invoke the substitute with mismatched envelope form, unaccepted MerkleStreamNative locator kind, unsupported SagaRun scope, and malformed/empty-vector regression fixtures, and map IncompletePieceCoverageForTranslation via map_composition_refusal_to_transport_error.
/// Assert: mismatched envelope form returns input_envelope_form_refusal, IncompletePieceCoverageForTranslation maps to slot_relation_refusal, unaccepted locator kind and SagaRun scope return input_slot_capability_refusal, and malformed/empty-vector fixtures return declaration_validation_refusal at InputEnvelope.
#[test]
fn invoke_enforces_pre_decode_acceptance_and_input_receipt_validation_refusals() {
    // Arrange
    let bt_only_decl = build_transport_declaration(TransportDeclarationOverrides {
        accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        ..Default::default()
    });
    let substitute =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(bt_only_decl),
            ..Default::default()
        });
    let acquire_payload = build_transport_port_payload(Default::default());
    let key = acquire_payload.execution_context.idempotency_key;
    let translate_req = build_root_to_locator_translation_envelope(
        RootToLocatorTranslationEnvelopeOverrides::default(),
    );
    let target = translate_req.target().clone();
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let translate_envelope = TransportTransferEnvelope::TranslateRootToLocator(translate_req);
    let acquire_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let native_translate_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            target_form: Some(target.form()),
            locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
            ..Default::default()
        });
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let key_exec_ctx = build_transport_execution_context(TransportExecutionContextOverrides {
        idempotency_key: Some(key),
    });
    let saga_exec_ctx = build_transport_execution_context(TransportExecutionContextOverrides {
        idempotency_key: Some(saga_run_key),
    });

    let regression_fixtures = malformed_transport_transfer_envelope_regression_fixtures();
    let matching_malformed = regression_fixtures
        .into_iter()
        .find(|env| {
            env.form() == translate_plan.expected_input_form()
                || env.form().locator_form().locator_kind() == SwarmLocatorKind::BitTorrentV1
        })
        .expect("regression fixtures contain a BitTorrentV1 malformed envelope");
    let malformed_plan = match matching_malformed.form() {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form,
            emitted_locator_kind,
            emitted_swarm_codec_kind,
        } => build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            target_form: Some(target_form),
            locator_kind: Some(emitted_locator_kind),
            swarm_codec_kind: Some(emitted_swarm_codec_kind),
            ..Default::default()
        }),
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind,
            swarm_codec_kind,
            ..
        } => build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            target_form: Some(target_form),
            locator_kind: Some(accepted_locator_kind),
            swarm_codec_kind: Some(swarm_codec_kind),
            ..Default::default()
        }),
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form,
            locator_kind,
            swarm_codec_kind,
            ..
        } => build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
            target_form: Some(target_form),
            locator_kind: Some(locator_kind),
            swarm_codec_kind: Some(swarm_codec_kind),
            ..Default::default()
        }),
    };
    let expected_decl_err = matching_malformed
        .validate_receipt(build_validate_transport_transfer_envelope_params(
            ValidateTransportTransferEnvelopeParamsOverrides {
                accepted_form: Some(malformed_plan.expected_input_form()),
            },
        ))
        .expect_err("malformed fixture fails validate_receipt");

    // Act
    let form_err = drive_bounded_future(substitute.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(acquire_plan),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(key_exec_ctx),
            envelope: Some(translate_envelope.clone()),
        }),
    ))
    .expect_err("mismatched envelope form must refuse");
    let relation_err = map_composition_refusal_to_transport_error(
        TransportIdentifier::Rqbit,
        translate_plan,
        key,
        TransportCompositionRefusal::IncompletePieceCoverageForTranslation {
            member: TransportIdentifier::Rqbit,
            relation: TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans,
            actual_coverage: TransportPieceCoverageMode::IncrementalPieceWindow,
        },
    );
    let cap_err = drive_bounded_future(substitute.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(native_translate_plan),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(key_exec_ctx),
            envelope: Some(translate_envelope.clone()),
        }),
    ))
    .expect_err("unaccepted locator kind must refuse");
    let scope_err = drive_bounded_future(substitute.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(translate_plan),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(saga_exec_ctx),
            envelope: Some(translate_envelope),
        }),
    ))
    .expect_err("SagaRun scope must refuse");
    let receipt_err = drive_bounded_future(substitute.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(malformed_plan),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(key_exec_ctx),
            envelope: Some(matching_malformed),
        }),
    ))
    .expect_err("malformed input envelope must fail receipt validation");

    // Assert
    let InputEnvelopeFormComparison::Distinct(distinct_forms) =
        DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
            expected_form: acquire_plan.expected_input_form(),
            actual_form: translate_plan.expected_input_form(),
        })
    else {
        panic!("acquire and translate forms are distinct");
    };
    assert_eq!(
        form_err,
        TransportError::input_envelope_form_refusal(TransportInputEnvelopeFormRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            idempotency_key: Some(key),
            forms: distinct_forms,
        })
    );
    assert_eq!(
        relation_err,
        TransportError::slot_relation_refusal(TransportSlotRelationRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: Some(key),
            violated_relation: TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans,
        })
    );
    assert_eq!(
        cap_err,
        TransportError::input_slot_capability_refusal(TransportInputSlotCapabilityRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: Some(key),
            slot: TransportInputSlot::ObjectTarget,
            capability_field: TransportCapabilityField::AcceptedLocatorKinds,
        })
    );
    assert_eq!(
        scope_err,
        TransportError::input_slot_capability_refusal(TransportInputSlotCapabilityRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: Some(saga_run_key),
            slot: TransportInputSlot::ObjectTarget,
            capability_field: TransportCapabilityField::SupportedOperations,
        })
    );
    assert_eq!(
        receipt_err,
        TransportError::declaration_validation_refusal(
            TransportDeclarationValidationRefusalParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                operation_kind: Some(malformed_plan.operation_kind()),
                idempotency_key: Some(key),
                boundary: TransportReceiptBoundary::InputEnvelope,
                error: expected_decl_err,
            },
        )
    );
} // invoke_enforces_pre_decode_acceptance_and_input_receipt_validation_refusals

/// Covers: SW-01@v4, EC-02@v4, BRANCH-INVOKE-DROP-BEFORE-POLL-NO-MUTATION
/// Contract: dropping an unpolled TransportPortSubstitute::invoke future leaves recorded_invocation_count, active_state (including OneShot faults), TransportSimulatedSwarm, and local verified-piece progress completely unchanged.
/// Arrange: a shared TransportSimulatedSwarm, a HealthySwarm seeder, a leecher with a OneShot DisconnectFault, and valid StageVerifiedObjectForSeeding and AcquireVerifiedPieces requests for the default 0-byte target.
/// Act: drop an unpolled seed future and inspect seeder/swarm; poll a seed future to populate the swarm; drop an unpolled acquire future on the OneShot-fault leecher, poll a second acquire future to confirm the OneShot fault fires, then drop an unpolled healthy acquire future and inspect local verified-piece progress.
/// Assert: dropping unpolled futures never increments recorded_invocation_count, never stages objects into TransportSimulatedSwarm, never consumes a OneShot fault, and never mutates local verified-piece progress.
#[test]
fn invoke_dropped_before_first_poll_performs_zero_state_mutation() {
    // Arrange
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let seeder =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let leecher =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides {
                    reason: Some(TransportInterruptionReason::PeerDisconnected),
                    verified_pieces_before_interruption: Some(0),
                    persistence: Some(TransportSubstituteFaultPersistence::OneShot),
                }),
            )),
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let seed_env = build_object_seeding_transfer_envelope(Default::default());
    let target = seed_env.target().clone();
    let seed_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(build_transport_stage_plan_params(
            TransportStagePlanParamsOverrides {
                operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
                target_form: Some(target.form()),
                locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
                swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
                peer_dial_policy: Some(Some(CandidatePeerPolicy::GlobalUnicastAdmitted)),
            },
        )),
    });
    let seed_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
            seed_env,
        )),
    });
    let acq_env = build_piece_acquisition_transfer_envelope(Default::default());
    let acq_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(build_transport_stage_plan_params(
            TransportStagePlanParamsOverrides {
                operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
                target_form: Some(acq_env.target().form()),
                locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
                swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
                peer_dial_policy: Some(Some(CandidatePeerPolicy::GlobalUnicastAdmitted)),
            },
        )),
    });
    let acq_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(acq_env)),
    });
    let inspect_params =
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides);
    let inspect_payload =
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(target),
        });

    // Act
    drop(seeder.invoke(seed_params, seed_payload.clone()));
    let catalog_after_unpolled_seed = swarm.inspect_catalog(
        build_inspect_simulated_swarm_params(InspectSimulatedSwarmParamsOverrides),
        build_inspect_simulated_swarm_payload(InspectSimulatedSwarmPayloadOverrides),
    );
    let seeder_after_unpolled_seed =
        seeder.inspect_target_state(inspect_params, inspect_payload.clone());

    let seeded_outcome = drive_bounded_future(seeder.invoke(seed_params, seed_payload));

    drop(leecher.invoke(acq_params, acq_payload.clone()));
    let leecher_after_unpolled_fault =
        leecher.inspect_target_state(inspect_params, inspect_payload.clone());
    let polled_fault_outcome =
        drive_bounded_future(leecher.invoke(acq_params, acq_payload.clone()));

    drop(leecher.invoke(acq_params, acq_payload));
    let leecher_after_unpolled_healthy =
        leecher.inspect_target_state(inspect_params, inspect_payload);

    // Assert
    assert!(catalog_after_unpolled_seed.staged_object_keys.is_empty());
    assert_eq!(seeder_after_unpolled_seed.recorded_invocation_count, 0);
    assert!(!seeder_after_unpolled_seed.staged_in_swarm);
    assert!(seeded_outcome.is_ok());
    assert_eq!(leecher_after_unpolled_fault.recorded_invocation_count, 0);
    assert!(!leecher_after_unpolled_fault.locally_verified_empty_root_leaf);
    let Err(fault_err) = polled_fault_outcome else {
        panic!("OneShot DisconnectFault must remain intact until first poll");
    };
    assert_eq!(
        fault_err.disposition(),
        TransportDisposition::PreEffectFailure
    );
    assert!(matches!(
        fault_err.refusal_detail(),
        Some(TransportRefusalDetail::ResumableTransferInterrupted {
            reason: TransportInterruptionReason::PeerDisconnected,
            ..
        })
    ));
    assert_eq!(leecher_after_unpolled_healthy.recorded_invocation_count, 1);
    assert!(
        leecher_after_unpolled_healthy
            .locally_verified_piece_indices
            .is_empty()
    );
    assert!(!leecher_after_unpolled_healthy.locally_verified_empty_root_leaf);
} // invoke_dropped_before_first_poll_performs_zero_state_mutation
