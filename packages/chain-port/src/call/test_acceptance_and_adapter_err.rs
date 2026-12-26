//! Unit tests for `call_chain` pre-decode `accept_chain` scope-violation vs form-refusal mapping and intact adapter `ChainError` surfacing.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    ChainAccessScopeOverrides, ChainCrossSlotRelation, ChainInputForms,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation,
    ChainStagePlanParamsOverrides, CurrentSettlementReferenceInputFormsOverrides,
    EvaluateAuthorizationInputFormsOverrides, ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    build_chain_access_scope, build_chain_member_declaration, build_chain_stage_plan_params,
    build_current_settlement_reference_input_forms, build_evaluate_authorization_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
};
use crate::error::{
    ChainAccessScopeTarget, ChainError, ChainPreEffectDisposition, ChainReceiptSlot,
    ChainValidErrorParams, ChainValidFailureEnvelope, ChainVerifiedScopeRejection,
    ChainVerifiedScopeRejectionConstructorParams, SampleChainMemberError,
    SampleChainMemberErrorOverrides, build_sample_chain_member_error,
};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, AttemptContextOverrides, ChainIdentifier,
    ChainReadObservationContextOverrides, build_archive_envelope_lookup_key, build_attempt_context,
    build_chain_read_observation_context,
};
use crate::port::AssetLedgerQueryTarget;

use super::call_chain;
use super::interface::{ChainCallInput, ChainInvocationEnvelope};
use super::mock::{
    ChainCallDepsConstructorParamsOverrides, ChainCallParamsOverrides, ChainCallPayloadOverrides,
    ChainEndpointOrdinalConstructorParamsOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps,
    build_chain_call_params, build_chain_call_payload, build_chain_endpoint_ordinal,
    build_chain_registered_endpoint,
};
use super::test_port_fixture::{
    TestChainPort, TestPortMode, build_single_endpoint_deps, poll_ready,
};

/// Covers: LC-01, CD-04, XA-06@v3, BRANCH-CALL-PRE-DECODE-ACCEPTANCE-SCOPE-VIOLATION, BRANCH-CALL-PRE-DECODE-ACCEPTANCE-FORM-REFUSAL
/// Contract: call_chain maps holder least-authority accept_chain refusals (ArchiveReadPermissionDenied, disallowed operation, disallowed alias namespace) to AccessScopeViolation and maps plan/form accept_chain refusals to deterministic ReceiptFormRefusal slots.
/// Arrange: a restricted Base endpoint disallowing archive reads, EvaluateAuthorization, and alias reads, plus a valid Base endpoint called with mismatched word layout.
/// Act: invoke call_chain for RecoverArchiveEnvelope (archive disabled), EvaluateAuthorization (disallowed operation), ReadAssetSupplyAndParameterSets AliasKey (namespace denied), and CurrentSettlementReference with Pq512 word layout.
/// Assert: archive, disallowed-operation, and alias calls yield whole AccessScopeViolation ChainError values with verified ChainAccessScopeTarget; word-layout refusal yields whole ReceiptFormRefusal ChainError on ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth.
#[test]
fn call_chain_maps_pre_decode_acceptance_scope_and_form_refusals() {
    // Arrange
    let restricted_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        allowed_operations: Some(BTreeSet::from([
            ChainOperation::CurrentSettlementReference,
            ChainOperation::ReadAssetSupplyAndParameterSets,
        ])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..ChainAccessScopeOverrides::default()
    });
    let restricted_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        access_scope: Some(restricted_scope.clone()),
        ..ChainMemberDeclarationOverrides::default()
    });
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let restricted_ep = build_chain_registered_endpoint(
        TestChainPort::compliant(ChainIdentifier::Base),
        ChainRegisteredEndpointConstructorParamsOverrides {
            endpoint_ordinal: Some(ord0),
            declaration: Some(restricted_decl),
        },
    );
    let restricted_deps =
        build_chain_call_deps(vec![restricted_ep], ChainCallDepsConstructorParamsOverrides);

    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let obs = build_chain_read_observation_context(ChainReadObservationContextOverrides {
        stage_idempotency_key: Some(Some(stage_key)),
        ..ChainReadObservationContextOverrides::default()
    });

    let lookup_key =
        build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides::default());
    let archive_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::RecoverArchiveEnvelope),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
            crate::declaration::build_recover_archive_envelope_input_forms(
                crate::declaration::RecoverArchiveEnvelopeInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    interval_form: Some(lookup_key.interval_index().form_descriptor()),
                    ..crate::declaration::RecoverArchiveEnvelopeInputFormsOverrides::default()
                },
            ),
        )),
    });
    let disallowed_attempt = build_attempt_context(AttemptContextOverrides::default());
    let disallowed_req_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..ChainAccessScopeOverrides::default()
    });
    let disallowed_op_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::EvaluateAuthorization),
                required_access_scope: Some(disallowed_req_scope),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::EvaluateAuthorization(
            build_evaluate_authorization_input_forms(EvaluateAuthorizationInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                handshake_key_form: Some(
                    disallowed_attempt.bound_handshake_key().form_descriptor(),
                ),
                interval_form: Some(disallowed_attempt.credential_interval().form_descriptor()),
                ..EvaluateAuthorizationInputFormsOverrides::default()
            }),
        )),
    });
    let alias_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
            build_read_asset_supply_and_parameter_sets_input_forms(
                ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    uses_alias_lookup: Some(true),
                    ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                },
            ),
        )),
    });
    let form_refusal_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::CurrentSettlementReference),
                required_access_scope: Some(restricted_scope.clone()),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::CurrentSettlementReference(
            build_current_settlement_reference_input_forms(
                CurrentSettlementReferenceInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    word_layout: Some(ChainIdentifier::ChainPq.word_layout()),
                    target_settlement_tier: Some(SettlementTierIdentifier::Soft),
                },
            ),
        )),
    });

    // Act
    let archive_err = poll_ready(call_chain(
        &restricted_deps,
        archive_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::RecoverArchiveEnvelope {
                minimum_reference: Some(*obs.settlement_reference()),
                lookup_key,
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("disabled archive history must yield AccessScopeViolation");

    let disallowed_op_err = poll_ready(call_chain(
        &restricted_deps,
        disallowed_op_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::EvaluateAuthorization {
                reference: *obs.settlement_reference(),
                attempt_context: disallowed_attempt,
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("disallowed operation must yield AccessScopeViolation");

    let alias_err = poll_ready(call_chain(
        &restricted_deps,
        alias_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::ReadAssetSupplyAndParameterSets {
                    reference: *obs.settlement_reference(),
                    query: AssetLedgerQueryTarget::AliasKey {
                        namespace: "crates.io".to_owned(),
                        opaque_version_key: vec![0xAA_u8; 4],
                    },
                },
            )),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("disallowed alias namespace must yield AccessScopeViolation");

    let form_err = poll_ready(call_chain(
        &restricted_deps,
        form_refusal_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::CurrentSettlementReference {
                target_tier: SettlementTierIdentifier::Soft,
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("word layout conflict must yield ReceiptFormRefusal");

    // Assert
    let expected_archive_rejection =
        ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: restricted_scope.clone(),
            target: ChainAccessScopeTarget::ArchiveHistoryDisabled,
        })
        .expect("archive rejection valid");
    let expected_op_rejection =
        ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: restricted_scope.clone(),
            target: ChainAccessScopeTarget::DisallowedOperation(
                ChainOperation::EvaluateAuthorization,
            ),
        })
        .expect("disallowed op rejection valid");
    let expected_alias_rejection =
        ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: restricted_scope,
            target: ChainAccessScopeTarget::DisallowedNamespace("crates.io".to_owned()),
        })
        .expect("disallowed namespace rejection valid");
    assert_eq!(
        archive_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation: ChainOperation::RecoverArchiveEnvelope,
                rejection: expected_archive_rejection,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
    assert_eq!(
        disallowed_op_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation: ChainOperation::EvaluateAuthorization,
                rejection: expected_op_rejection,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
    assert_eq!(
        alias_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation: ChainOperation::ReadAssetSupplyAndParameterSets,
                rejection: expected_alias_rejection,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
    assert_eq!(
        form_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::CurrentSettlementReference,
                slot: ChainReceiptSlot::CrossSlot(
                    ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
                ),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
} // call_chain_maps_pre_decode_acceptance_scope_and_form_refusals

/// Covers: XA-06@v3, BRANCH-CALL-ADAPTER-ERROR-SURFACED-INTACT@v3
/// Contract: when IChainPort resolves to Err(adapter_error), call_chain surfaces adapter_error intact preserving disposition, opaque member source downcasting, and operation identity.
/// Arrange: Base[0] deps wired with TestChainPort in ReturnMemberError mode.
/// Act: invoke call_chain for CurrentSettlementReference.
/// Assert: returned error equals the whole PreEffectFailure ChainError for CurrentSettlementReference and downcast_member_source_ref::<SampleChainMemberError>() equals the whole expected SampleChainMemberError (code 42, label "adapter_rpc_timeout").
#[test]
fn call_chain_surfaces_adapter_error_and_opaque_member_source_intact() {
    // Arrange
    let deps = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::ReturnMemberError);
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let obs = build_chain_read_observation_context(ChainReadObservationContextOverrides {
        stage_idempotency_key: Some(Some(stage_key)),
        ..ChainReadObservationContextOverrides::default()
    });
    let params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::CurrentSettlementReference),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        ..ChainCallParamsOverrides::default()
    });
    let expected_member_error = build_sample_chain_member_error(SampleChainMemberErrorOverrides {
        member: Some(ChainIdentifier::Base),
        operation: Some(ChainOperation::CurrentSettlementReference),
        code: Some(42_u16),
    });
    let expected_outer = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::PreEffectMember {
            disposition: ChainPreEffectDisposition::PreEffectFailure,
            member: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
            source: Box::new(expected_member_error),
            recovered_input: None,
        },
        observation_context: None,
    });

    // Act
    let err = poll_ready(call_chain(
        &deps,
        params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::CurrentSettlementReference {
                target_tier: SettlementTierIdentifier::Soft,
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("adapter error must propagate intact");

    // Assert
    assert_eq!(err, expected_outer);
    let member_source = err
        .downcast_member_source_ref::<SampleChainMemberError>()
        .expect("opaque member source must downcast to SampleChainMemberError");
    assert_eq!(member_source, &expected_member_error);
} // call_chain_surfaces_adapter_error_and_opaque_member_source_intact
