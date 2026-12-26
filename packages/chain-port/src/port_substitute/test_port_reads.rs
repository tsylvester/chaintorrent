//! Unit tests for `IChainPort` pre-fold discovery, fault/scope gates, settlement-reference, and tier-inspection operations on [`super::ChainPortSubstitute`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    ChainAccessScopeOverrides, ChainMemberDeclarationOverrides, ChainOperation,
    ChainStagePlanParamsOverrides, build_chain_access_scope, build_chain_member_declaration,
    build_chain_stage_plan_params,
};
use crate::error::{
    ChainAccessScopeTarget, ChainError, ChainPreEffectDisposition, ChainQuorumRefusal,
    ChainValidErrorParams, ChainValidFailureEnvelope, ChainVerifiedScopeRejection,
    ChainVerifiedScopeRejectionConstructorParams, ServiceDeclarationRefusal,
    ValidChainQuorumRefusal, ValidChainQuorumRefusalParams, ValidQuorumReorg,
    ValidServiceDeclarationFailure, ValidServiceDeclarationRefusalParams,
    ValidUnreachableEndpointsParams, VerifiedInsufficientQuorumAgreement,
    VerifiedUnreachableEndpoints, ZeroReachableQuorumParams,
};
use crate::ledger_views::{
    AttemptContextOverrides, ChainIdentifier, SettlementReferenceOverrides, build_attempt_context,
    build_settlement_reference,
};
use crate::port::{
    CurrentSettlementReferenceParams, CurrentSettlementReferencePayload,
    EvaluateAuthorizationParams, EvaluateAuthorizationPayload, IChainPort,
    InspectReferenceTierParams, InspectReferenceTierPayload, RecoverArchiveEnvelopeParams,
    RecoverArchiveEnvelopePayload,
};

use super::test::poll_ready;
use super::{
    ChainPortSubstituteOverrides, ChainSubstituteActivePosture,
    ChainSubstituteInitialStateOverrides, ChainSubstituteMemberError,
    ChainSubstituteSupersededReorgEntryOverrides, ChainSubstituteTierTimelineOverrides,
    ConfigureEndpointPostureParams, ConfigureEndpointPosturePayload,
    build_chain_port_contract_payload, build_chain_port_substitute,
    build_chain_substitute_initial_state, build_chain_substitute_superseded_reorg_entry,
    build_chain_substitute_tier_timeline,
};

/// Covers: XA-06@v3, BRANCH-PORT-PRE-FOLD-INJECTED-OR-TRANSPORT-REFUSAL, BRANCH-PORT-PRE-FOLD-PARAM-POLICY-OR-TIER-REFUSAL, BRANCH-PORT-PRE-FOLD-DECLARATION-SUCCESS@v3
/// Contract: read_service_declaration returns ServiceDeclarationRefusal with downcastable ChainSubstituteMemberError on injected/transport faults, refuses wrong chain or policy parameters, and returns member_declaration and observed_head_reference when healthy.
/// Arrange: Base ChainPortSubstitute in HealthyCanonical, PreFoldFault, and TransportUnavailable postures plus coherent pre-fold params/payload and wrong-chain params.
/// Act: invoke IChainPort::read_service_declaration across healthy, wrong-chain, TransportUnavailable, and PreFoldFault cases.
/// Assert: healthy call returns Ok matching Base and seed.active_reference; wrong-chain returns whole-error ChainIdMismatch; TransportUnavailable and PreFoldFault return whole-error EndpointUnreachable and TlsProfileRejected each carrying downcastable PreFoldTransportTimeout.
#[test]
fn pre_fold_read_service_declaration_covers_success_policy_and_transport_refusals() {
    // Arrange
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let seed = build_chain_port_contract_payload(Default::default());
    let expected_tls_form = seed.pre_fold_params.expected_tls_profile_form;
    let mut wrong_chain_params = seed.pre_fold_params.clone();
    wrong_chain_params.expected_chain = ChainIdentifier::ChainPq;

    // Act
    let ok = poll_ready(
        sub.read_service_declaration(seed.pre_fold_params.clone(), seed.pre_fold_payload.clone()),
    );
    let err_wrong_chain =
        poll_ready(sub.read_service_declaration(wrong_chain_params, seed.pre_fold_payload.clone()));
    let _ = sub
        .configure_endpoint_posture(
            ConfigureEndpointPostureParams {
                expected_chain: ChainIdentifier::Base,
            },
            ConfigureEndpointPosturePayload {
                posture: ChainSubstituteActivePosture::TransportUnavailable,
            },
        )
        .expect("switch to TransportUnavailable");
    let err_transport = poll_ready(
        sub.read_service_declaration(seed.pre_fold_params.clone(), seed.pre_fold_payload.clone()),
    );
    let _ = sub
        .configure_endpoint_posture(
            ConfigureEndpointPostureParams {
                expected_chain: ChainIdentifier::Base,
            },
            ConfigureEndpointPosturePayload {
                posture: ChainSubstituteActivePosture::PreFoldFault {
                    failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                        chain_identifier: ChainIdentifier::Base,
                        expected_profile_form: seed.pre_fold_params.expected_tls_profile_form,
                    },
                    attach_member_source: true,
                },
            },
        )
        .expect("switch to PreFoldFault");
    let err_fault =
        poll_ready(sub.read_service_declaration(seed.pre_fold_params, seed.pre_fold_payload));

    // Assert
    let ok_out = ok.expect("healthy pre-fold declaration succeeds");
    assert_eq!(
        ok_out.member_declaration.identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(ok_out.observed_head_reference, seed.active_reference);
    let observed_chain_id = ok_out
        .member_declaration
        .service_capabilities()
        .caip2_chain_id()
        .chain_id();
    assert_eq!(
        err_wrong_chain.expect_err("wrong chain refused"),
        ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
            failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                expected_chain: ChainIdentifier::ChainPq,
                observed_chain_id: Some(observed_chain_id),
            },
            member_source: None,
        })
    );
    let tr_err = err_transport.expect_err("transport unavailable refused");
    assert_eq!(
        tr_err,
        ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
            failure: ValidServiceDeclarationFailure::EndpointUnreachable {
                chain_identifier: ChainIdentifier::Base,
                counts: VerifiedUnreachableEndpoints::from_valid(ValidUnreachableEndpointsParams {
                    configured_endpoint_count: NonZeroU8::MIN.saturating_add(2_u8),
                }),
            },
            member_source: None,
        })
    );
    assert_eq!(
        tr_err.downcast_member_source_ref::<ChainSubstituteMemberError>(),
        Some(&ChainSubstituteMemberError::PreFoldTransportTimeout {
            chain: ChainIdentifier::Base,
        })
    );
    let pf_err = err_fault.expect_err("injected pre-fold fault refused");
    assert_eq!(
        pf_err,
        ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
            failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                chain_identifier: ChainIdentifier::Base,
                expected_profile_form: expected_tls_form,
            },
            member_source: None,
        })
    );
    assert_eq!(
        pf_err.downcast_member_source_ref::<ChainSubstituteMemberError>(),
        Some(&ChainSubstituteMemberError::PreFoldTransportTimeout {
            chain: ChainIdentifier::Base,
        })
    );
} // pre_fold_read_service_declaration_covers_success_policy_and_transport_refusals

/// Covers: XA-06@v3, BRANCH-PORT-POST-ADMISSION-TRANSPORT-OR-QUORUM-FAULT@v3, BRANCH-PORT-POST-ADMISSION-SCOPE-OR-PLAN-REFUSAL
/// Contract: post-admission reads return PreEffectFailure with downcastable RpcEndpointUnavailable on TransportUnavailable, QuorumVerification on QuorumFault, and AccessScopeViolation on narrowed scope breaches.
/// Arrange: Base ChainPortSubstitute switched across TransportUnavailable, QuorumFault, and a narrowed-scope substitute disallowing archive reads and foreign contracts.
/// Act: invoke current_settlement_reference under fault postures and recover_archive_envelope / evaluate_authorization under narrowed scope.
/// Assert: fault and narrowed-scope calls fail with whole-error ChainError values (PreEffectMember with downcastable RpcEndpointUnavailable, QuorumRefusal with aligned CurrentSettlementReference, and ScopeViolation on disallowed archive operation and disallowed foreign contract).
#[test]
fn post_admission_enforces_transport_quorum_faults_and_least_authority_scope() {
    // Arrange
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let seed = build_chain_port_contract_payload(Default::default());
    let decl = poll_ready(
        sub.read_service_declaration(seed.pre_fold_params.clone(), seed.pre_fold_payload.clone()),
    )
    .expect("pre-fold declaration")
    .member_declaration;
    let plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::CurrentSettlementReference),
        required_access_scope: Some(decl.access_scope().clone()),
        ..Default::default()
    });
    let three = NonZeroU8::new(3_u8).expect("3 is nonzero");

    // Act: TransportUnavailable
    let _ = sub
        .configure_endpoint_posture(
            ConfigureEndpointPostureParams {
                expected_chain: ChainIdentifier::Base,
            },
            ConfigureEndpointPosturePayload {
                posture: ChainSubstituteActivePosture::TransportUnavailable,
            },
        )
        .expect("transport posture");
    let tr_err = poll_ready(sub.current_settlement_reference(
        CurrentSettlementReferenceParams {
            plan_params: plan.clone(),
            target_tier: SettlementTierIdentifier::Soft,
        },
        CurrentSettlementReferencePayload {
            observation_context: seed.observation_context,
        },
    ))
    .expect_err("transport fault returns ChainError");

    // Act: QuorumFault
    let _ = sub
        .configure_endpoint_posture(
            ConfigureEndpointPostureParams {
                expected_chain: ChainIdentifier::Base,
            },
            ConfigureEndpointPosturePayload {
                posture: ChainSubstituteActivePosture::QuorumFault {
                    disposition: ChainPreEffectDisposition::ValueRefusal,
                    refusal: ValidChainQuorumRefusal::InsufficientAgreement {
                        chain_identifier: ChainIdentifier::Base,
                        operation: ChainOperation::EvaluateAuthorization,
                        counts: VerifiedInsufficientQuorumAgreement::from_valid(
                            ZeroReachableQuorumParams {
                                configured_endpoint_count: three,
                            },
                        ),
                    },
                },
            },
        )
        .expect("quorum posture");
    let q_err = poll_ready(sub.current_settlement_reference(
        CurrentSettlementReferenceParams {
            plan_params: plan,
            target_tier: SettlementTierIdentifier::Soft,
        },
        CurrentSettlementReferencePayload {
            observation_context: seed.observation_context,
        },
    ))
    .expect_err("quorum fault returns ChainError");

    // Act: narrowed scope rejecting RecoverArchiveEnvelope and foreign contract on EvaluateAuthorization
    let narrowed_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        caip2_chain_id: Some(decl.service_capabilities().caip2_chain_id().clone()),
        allowed_operations: Some(BTreeSet::from([
            ChainOperation::CurrentSettlementReference,
            ChainOperation::EvaluateAuthorization,
        ])),
        contract_scope: Some(
            crate::declaration::ChainContractTargetScope::RegistryBoundDefaultsOnly,
        ),
        namespace_scope: Some(crate::declaration::ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
    });
    let narrowed_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        access_scope: Some(narrowed_scope.clone()),
        ..Default::default()
    });
    let narrowed_sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        initial_state: Some(build_chain_substitute_initial_state(
            ChainSubstituteInitialStateOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                member_declaration: Some(narrowed_decl),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let archive_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::RecoverArchiveEnvelope),
        required_access_scope: Some(decl.access_scope().clone()),
        ..Default::default()
    });
    let scope_err = poll_ready(narrowed_sub.recover_archive_envelope(
        RecoverArchiveEnvelopeParams {
            plan_params: archive_plan,
        },
        RecoverArchiveEnvelopePayload {
            observation_context: seed.observation_context,
            minimum_reference: None,
            lookup_key: seed.archive_lookup_key,
        },
    ))
    .expect_err("narrowed scope rejects archive read");
    let auth_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EvaluateAuthorization),
        required_access_scope: Some(narrowed_scope.clone()),
        ..Default::default()
    });
    let foreign_attempt = build_attempt_context(AttemptContextOverrides {
        entitlement_contract: Some(seed.narrowed_scope_rejected_contract.clone()),
        settlement_reference: Some(seed.active_reference),
        ..Default::default()
    });
    let contract_err = poll_ready(narrowed_sub.evaluate_authorization(
        EvaluateAuthorizationParams {
            plan_params: auth_plan,
        },
        EvaluateAuthorizationPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            attempt_context: foreign_attempt,
        },
    ))
    .expect_err("narrowed scope rejects foreign contract");

    // Assert
    assert_eq!(
        tr_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::PreEffectFailure,
                member: ChainIdentifier::Base,
                operation: ChainOperation::CurrentSettlementReference,
                source: Box::new(ChainSubstituteMemberError::RpcEndpointUnavailable {
                    chain: ChainIdentifier::Base,
                    operation: ChainOperation::CurrentSettlementReference,
                }),
                recovered_input: None,
            },
            observation_context: Some(seed.observation_context),
        })
    );
    assert_eq!(
        tr_err.downcast_member_source_ref::<ChainSubstituteMemberError>(),
        Some(&ChainSubstituteMemberError::RpcEndpointUnavailable {
            chain: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
        })
    );
    assert_eq!(
        q_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::QuorumRefusal {
                disposition: ChainPreEffectDisposition::ValueRefusal,
                quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                    refusal: ValidChainQuorumRefusal::InsufficientAgreement {
                        chain_identifier: ChainIdentifier::Base,
                        operation: ChainOperation::CurrentSettlementReference,
                        counts: VerifiedInsufficientQuorumAgreement::from_valid(
                            ZeroReachableQuorumParams {
                                configured_endpoint_count: three,
                            }
                        ),
                    },
                }),
                recovered_input: None,
            },
            observation_context: Some(seed.observation_context),
        })
    );
    let expected_rejection =
        ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: narrowed_scope.clone(),
            target: ChainAccessScopeTarget::DisallowedOperation(
                ChainOperation::RecoverArchiveEnvelope,
            ),
        })
        .expect("disallowed RecoverArchiveEnvelope constructs valid scope rejection");
    assert_eq!(
        scope_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation: ChainOperation::RecoverArchiveEnvelope,
                rejection: expected_rejection,
                recovered_input: None,
            },
            observation_context: Some(seed.observation_context),
        })
    );
    let caps = decl.service_capabilities();
    let expected_contract_rejection =
        ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: narrowed_scope,
            target: ChainAccessScopeTarget::DisallowedContract {
                contract: seed.narrowed_scope_rejected_contract,
                registry_contract: caps.registry_contract().clone(),
                adapter_registry_contract: caps.adapter_registry_contract().clone(),
            },
        })
        .expect("disallowed foreign contract constructs valid scope rejection");
    assert_eq!(
        contract_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation: ChainOperation::EvaluateAuthorization,
                rejection: expected_contract_rejection,
                recovered_input: None,
            },
            observation_context: Some(seed.observation_context),
        })
    );
} // post_admission_enforces_transport_quorum_faults_and_least_authority_scope

/// Covers: XA-06@v3, EC-08, BRANCH-PORT-SETTLEMENT-REFERENCE-AND-INSPECT-TIER
/// Contract: current_settlement_reference serves canonical or lagging heads and refuses unreached tiers with TargetTierNotYetReached; inspect_reference_tier serves canonical inspections, replaced reorgs, and unreplaced ReferenceSupersededByReorg.
/// Arrange: Base substitute with canonical Soft head, unreplaced pre-Hard reorg checkpoint, and replaced pre-Hard reorg checkpoint.
/// Act: call current_settlement_reference (Soft and unreached Settled on Soft-only timeline) and inspect_reference_tier (canonical, replaced reorg, unreplaced reorg).
/// Assert: exact references, replacement_reference values, TargetTierNotYetReached source, and ReferenceSupersededByReorg refusal match.
#[test]
fn settlement_reference_and_inspect_tier_cover_canonical_reorg_and_unreached_tier() {
    // Arrange
    let seed = build_chain_port_contract_payload(Default::default());
    let soft = seed.active_reference;
    let reorg_unreplaced = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(soft.chain_id_number()),
        block_height: Some(soft.block_height() - 2),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(soft.block_timestamp_unix_seconds() - 24),
        ..Default::default()
    });
    let reorg_replaced = seed.pre_hard_reorg_checkpoint;
    let replaced_entry = build_chain_substitute_superseded_reorg_entry(
        ChainSubstituteSupersededReorgEntryOverrides {
            superseded_reference: Some(reorg_replaced),
            replacement_reference: Some(Some(soft)),
            ..Default::default()
        },
    );
    let unreplaced_entry = build_chain_substitute_superseded_reorg_entry(
        ChainSubstituteSupersededReorgEntryOverrides {
            superseded_reference: Some(reorg_unreplaced),
            replacement_reference: Some(None),
            ..Default::default()
        },
    );
    let timeline = build_chain_substitute_tier_timeline(ChainSubstituteTierTimelineOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(soft.chain_id_number()),
        tier_heads: Some(BTreeMap::from([(SettlementTierIdentifier::Soft, soft)])),
        superseded_reorgs: Some(vec![replaced_entry, unreplaced_entry]),
        ..Default::default()
    });
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        initial_state: Some(build_chain_substitute_initial_state(
            ChainSubstituteInitialStateOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                tier_timeline: Some(timeline),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let decl = poll_ready(
        sub.read_service_declaration(seed.pre_fold_params.clone(), seed.pre_fold_payload.clone()),
    )
    .expect("healthy pre-fold declaration")
    .member_declaration;
    let cur_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::CurrentSettlementReference),
        required_access_scope: Some(decl.access_scope().clone()),
        ..Default::default()
    });
    let insp_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::InspectReferenceTier),
        required_access_scope: Some(decl.access_scope().clone()),
        ..Default::default()
    });

    // Act
    let ok_cur = poll_ready(sub.current_settlement_reference(
        CurrentSettlementReferenceParams {
            plan_params: cur_plan.clone(),
            target_tier: SettlementTierIdentifier::Soft,
        },
        CurrentSettlementReferencePayload {
            observation_context: seed.observation_context,
        },
    ));
    let err_unreached = poll_ready(sub.current_settlement_reference(
        CurrentSettlementReferenceParams {
            plan_params: cur_plan,
            target_tier: SettlementTierIdentifier::Settled,
        },
        CurrentSettlementReferencePayload {
            observation_context: seed.observation_context,
        },
    ));
    let ok_canonical = poll_ready(sub.inspect_reference_tier(
        InspectReferenceTierParams {
            plan_params: insp_plan.clone(),
        },
        InspectReferenceTierPayload {
            observation_context: seed.observation_context,
            checkpoint: soft,
            observed_now_unix_seconds: seed.observed_now_unix_seconds,
        },
    ));
    let ok_replaced = poll_ready(sub.inspect_reference_tier(
        InspectReferenceTierParams {
            plan_params: insp_plan.clone(),
        },
        InspectReferenceTierPayload {
            observation_context: seed.observation_context,
            checkpoint: reorg_replaced,
            observed_now_unix_seconds: seed.observed_now_unix_seconds,
        },
    ));
    let err_unreplaced = poll_ready(sub.inspect_reference_tier(
        InspectReferenceTierParams {
            plan_params: insp_plan,
        },
        InspectReferenceTierPayload {
            observation_context: seed.observation_context,
            checkpoint: reorg_unreplaced,
            observed_now_unix_seconds: seed.observed_now_unix_seconds,
        },
    ));

    // Assert
    assert_eq!(ok_cur.expect("Soft tier reached").reference, soft);
    let unreached_err = err_unreached.expect_err("Settled not yet reached");
    let expected_unreached_source = ChainSubstituteMemberError::TargetTierNotYetReached {
        chain: ChainIdentifier::Base,
        requested_tier: SettlementTierIdentifier::Settled,
        highest_available_tier: SettlementTierIdentifier::Soft,
    };
    assert_eq!(
        unreached_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::ValueRefusal,
                member: ChainIdentifier::Base,
                operation: ChainOperation::CurrentSettlementReference,
                source: Box::new(expected_unreached_source),
                recovered_input: None,
            },
            observation_context: Some(seed.observation_context),
        })
    );
    assert_eq!(
        unreached_err.downcast_member_source_ref::<ChainSubstituteMemberError>(),
        Some(&expected_unreached_source)
    );
    assert_eq!(
        ok_canonical
            .expect("canonical inspect")
            .replacement_reference,
        None
    );
    assert_eq!(
        ok_replaced
            .expect("replaced reorg inspect")
            .replacement_reference,
        Some(soft)
    );
    assert_eq!(
        err_unreplaced.expect_err("unreplaced reorg refused"),
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::QuorumRefusal {
                disposition: ChainPreEffectDisposition::ValueRefusal,
                quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                    refusal: ValidChainQuorumRefusal::SupersededByReorg {
                        operation: ChainOperation::InspectReferenceTier,
                        reorg: ValidQuorumReorg::Unreplaced {
                            superseded_reference: reorg_unreplaced,
                        },
                    },
                }),
                recovered_input: None,
            },
            observation_context: Some(seed.observation_context),
        })
    );
} // settlement_reference_and_inspect_tier_cover_canonical_reorg_and_unreached_tier
