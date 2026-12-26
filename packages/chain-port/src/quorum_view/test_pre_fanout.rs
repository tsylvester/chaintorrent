//! Unit tests proving clock wiring/acceptance, chain endpoint count floor, chain acceptance, uniform TLS profile, and pinned settlement-tier floor checks for [`super::read_quorum_view`].

use std::collections::BTreeMap;
use std::num::NonZeroU8;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::acceptance::ClockCompositionRefusal;
use clock_port::call::{CallClockDepsOverrides, build_call_clock_deps};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParamsOverrides,
    FreshnessWindowBoundsOverrides, build_clock_stage_plan_params, build_freshness_window_bounds,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockRefusalDetail,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::acceptance::{ChainAcceptanceSlot, ChainCompositionRefusal};
use crate::call::{
    ChainCallDepsConstructorParamsOverrides, ChainEndpointOrdinalConstructorParamsOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps,
    build_chain_endpoint_ordinal, build_chain_registered_endpoint,
};
use crate::declaration::{
    BaseServiceCapabilitiesOverrides, ChainAccessScopeOverrides, ChainInputForms,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation,
    ChainServiceCapabilities, CurrentSettlementReferenceInputFormsOverrides,
    build_base_service_capabilities, build_chain_access_scope, build_chain_member_declaration,
    build_current_settlement_reference_input_forms,
};
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainQuorumRefusal, ChainValidErrorParams,
    ChainValidFailureEnvelope, ValidChainQuorumRefusal, ValidChainQuorumRefusalParams,
    VerifiedInsufficientQuorumAgreement, VerifiedInsufficientSettlementTier,
    VerifiedInsufficientSettlementTierConstructorParams, ZeroReachableQuorumParams,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    BuiltClockTestDeps, BuiltQuorumCallPair, BuiltQuorumTestDeps, QuorumReadQuery,
    QuorumReferenceSelection, QuorumViewError, QuorumViewValidationError,
};
use super::mock::{
    ReadQuorumViewDepsOverrides, ReadQuorumViewParamsOverrides, ReadQuorumViewPayloadOverrides,
    build_read_quorum_view_deps, build_read_quorum_view_params, build_read_quorum_view_payload,
};
use super::read_quorum_view;
use super::test_fixture::{QuorumTestChainPort, poll_to_ready};
use super::test_fixture_helpers::{
    QuorumTestCallParams, build_chain_deps_for, build_clock_deps_at, build_full_declaration,
    build_keyed_obs_context, build_params_and_payload, build_plan_for_op,
    build_quorum_deps_with_clock, build_ref_at,
};

/// Covers: XA-06@v3, BRANCH-QUORUM-UNWIRED-OR-UNACCEPTED-CLOCK-REFUSAL@v2
/// Contract: read_quorum_view delegates an unwired ClockIdentifier through read_clock returning Clock(UnselectedIdentifier) and surfaces boxed ClockCompositionRefusal when accept_clock_forms rejects the wired clock plan.
/// Arrange: ReadQuorumViewDeps with empty CallClockDeps, and ReadQuorumViewDeps with a wired OsClock whose declaration rejects a 15s freshness window profile.
/// Act: invoke read_quorum_view on both fixtures.
/// Assert: empty clock table yields ClockError(ValueRefusal, UnselectedIdentifier) and undeclared clock form yields Validation(ClockAcceptance(RequestedFormNotDeclared)).
#[test]
fn unwired_or_unaccepted_clock_is_refused_before_rpc_fanout() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        150,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let chain_deps = build_chain_deps_for(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
    );
    let empty_clock_deps =
        build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
    let unwired_deps = build_read_quorum_view_deps(
        chain_deps,
        empty_clock_deps,
        ReadQuorumViewDepsOverrides::default(),
    );
    let BuiltQuorumTestDeps {
        deps: wired_deps,
        substitute: _sub,
        clock_plan_params: _clock_plan_30s,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
        1_700_000_005_000,
        30_000,
    );
    let plan_15s = build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
        required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        requested_form: Some(ClockRequestForm::FreshnessWindowCheck(
            build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                declared_window_millis: Some(15_000),
                stricter_local_cap_millis: Some(None),
            }),
        )),
    });
    let BuiltQuorumCallPair {
        params: params_unwired,
        payload: payload_unwired,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: plan_15s,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let (params_unaccepted, payload_unaccepted) = (params_unwired.clone(), payload_unwired.clone());

    // Act
    let unwired_res = poll_to_ready(read_quorum_view(
        &unwired_deps,
        params_unwired,
        payload_unwired,
    ));
    let unaccepted_res = poll_to_ready(read_quorum_view(
        &wired_deps,
        params_unaccepted,
        payload_unaccepted,
    ));

    // Assert
    assert_eq!(
        unwired_res,
        Err(QuorumViewError::Clock(Box::new(ClockError::new(
            ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                    identifier: ClockIdentifier::OsClock,
                }),
            }
        ))))
    );
    assert_eq!(
        unaccepted_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::ClockAcceptance(Box::new(
                ClockCompositionRefusal::RequestedFormNotDeclared {
                    member: ClockIdentifier::OsClock,
                    requested_form: plan_15s.requested_form,
                }
            ))
        )))
    );
} // unwired_or_unaccepted_clock_is_refused_before_rpc_fanout

/// Covers: XA-06@v3, BRANCH-QUORUM-UNSELECTED-CHAIN-OR-INSUFFICIENT-CONFIGURED-ENDPOINTS
/// Contract: read_quorum_view refuses an unconfigured ChainIdentifier with UnselectedMember and fewer than 3 configured endpoints with InsufficientReachableAgreement without issuing under-quorum RPC calls.
/// Arrange: ReadQuorumViewDeps configured only with 2 Base endpoints queried for Chain_PQ (unselected) and for Base (2 < 3 configured endpoints).
/// Act: invoke read_quorum_view for Chain_PQ and for Base.
/// Assert: Chain_PQ returns ChainError(UnselectedIdentifier) and Base returns ChainError(QuorumVerification(InsufficientReachableAgreement { 2, 0, 0 })).
#[test]
fn unselected_chain_or_under_three_configured_endpoints_fails_closed() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        150,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let pq_ref = build_ref_at(
        ChainIdentifier::ChainPq,
        150,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x22,
    );
    let BuiltQuorumTestDeps {
        deps: deps_two_base,
        substitute: _sub,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
        1_700_000_005_000,
        30_000,
    );
    let BuiltQuorumCallPair {
        params: p_pq,
        payload: pl_pq,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::ChainPq,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: pq_ref,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let expected_pq_obs = pl_pq.observation_context;
    let BuiltQuorumCallPair {
        params: p_base,
        payload: pl_base,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let expected_base_obs = pl_base.observation_context;
    let two_endpoints = match NonZeroU8::new(2) {
        Some(n) => n,
        None => unreachable!("2 is nonzero"),
    };

    // Act
    let unselected_res = poll_to_ready(read_quorum_view(&deps_two_base, p_pq, pl_pq));
    let under_quorum_res = poll_to_ready(read_quorum_view(&deps_two_base, p_base, pl_base));

    // Assert
    assert_eq!(
        unselected_res,
        Err(QuorumViewError::Chain(Box::new(ChainError::from_valid(
            ChainValidErrorParams {
                envelope: ChainValidFailureEnvelope::UnselectedMember {
                    member: Some(ChainIdentifier::ChainPq),
                    operation: ChainOperation::CurrentSettlementReference,
                    identifier: ChainIdentifier::ChainPq,
                    recovered_input: None,
                },
                observation_context: Some(expected_pq_obs),
            }
        ))))
    );
    assert_eq!(
        under_quorum_res,
        Err(QuorumViewError::Chain(Box::new(ChainError::from_valid(
            ChainValidErrorParams {
                envelope: ChainValidFailureEnvelope::QuorumRefusal {
                    disposition: ChainPreEffectDisposition::ValueRefusal,
                    quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                        refusal: ValidChainQuorumRefusal::InsufficientAgreement {
                            chain_identifier: ChainIdentifier::Base,
                            operation: ChainOperation::CurrentSettlementReference,
                            counts: VerifiedInsufficientQuorumAgreement::from_valid(
                                ZeroReachableQuorumParams {
                                    configured_endpoint_count: two_endpoints,
                                }
                            ),
                        },
                    }),
                    recovered_input: None,
                },
                observation_context: Some(expected_base_obs),
            }
        ))))
    );
} // unselected_chain_or_under_three_configured_endpoints_fails_closed

/// Covers: XA-06@v3, BS36, BRANCH-QUORUM-PRE-FANOUT-CHAIN-ACCEPTANCE-OR-TIER-FLOOR-REFUSAL
/// Contract: read_quorum_view refuses cross-endpoint TLS profile disagreement, holder access-scope widening, DiscoverCommonHead tier-floor violations via ChainAcceptance, and under-tiered PinnedCheckpoint via ChainQuorumRefusal::InsufficientSettlementTier.
/// Arrange: 3-endpoint Base pool with mismatched TLS profile on endpoint 2, 3-endpoint pool with narrowed endpoint scope, and 3-endpoint healthy pool queried with Hard floor against a Soft pinned checkpoint and Included discovery tier.
/// Act: invoke read_quorum_view across all four refusal configurations.
/// Assert: TLS mismatch returns TlsTransportProfileDisagreement, narrowed scope returns HolderScopeWideningRefused, Included discovery on Soft plan returns ChainAcceptance(InsufficientSettlementTier), and Soft pinned checkpoint on Hard plan returns Chain(InsufficientSettlementTier).
#[test]
fn pre_fanout_chain_acceptance_tls_uniformity_and_pinned_tier_floor_fail_closed() {
    // Arrange
    let soft_ref = build_ref_at(
        ChainIdentifier::Base,
        150,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let base_decl = build_full_declaration(ChainIdentifier::Base);
    let alt_tls_profile = match base_decl.service_capabilities().tls_profile_form() {
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
        }
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
        }
    };
    let alt_caps = ChainServiceCapabilities::Base(build_base_service_capabilities(
        BaseServiceCapabilitiesOverrides {
            tls_profile_form: Some(alt_tls_profile),
            ..BaseServiceCapabilitiesOverrides::default()
        },
    ));
    let alt_tls_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        access_scope: Some(base_decl.access_scope().clone()),
        service_capabilities: Some(alt_caps),
        ..ChainMemberDeclarationOverrides::default()
    });
    let tls_mismatch_chain_deps = build_chain_call_deps(
        vec![
            build_chain_registered_endpoint(
                QuorumTestChainPort::healthy(ChainIdentifier::Base, soft_ref),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                        ChainEndpointOrdinalConstructorParamsOverrides { ordinal: Some(0) },
                    )),
                    declaration: Some(base_decl.clone()),
                },
            ),
            build_chain_registered_endpoint(
                QuorumTestChainPort::healthy(ChainIdentifier::Base, soft_ref),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                        ChainEndpointOrdinalConstructorParamsOverrides { ordinal: Some(1) },
                    )),
                    declaration: Some(base_decl.clone()),
                },
            ),
            build_chain_registered_endpoint(
                QuorumTestChainPort::healthy(ChainIdentifier::Base, soft_ref),
                ChainRegisteredEndpointConstructorParamsOverrides {
                    endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                        ChainEndpointOrdinalConstructorParamsOverrides { ordinal: Some(2) },
                    )),
                    declaration: Some(alt_tls_decl),
                },
            ),
        ],
        ChainCallDepsConstructorParamsOverrides,
    );
    let BuiltQuorumTestDeps {
        deps: healthy_deps,
        substitute: _sub,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, soft_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, soft_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, soft_ref),
        ],
        1_700_000_005_000,
        30_000,
    );
    let BuiltClockTestDeps {
        clock_deps: clock_deps_tls,
        substitute: _sub2,
        clock_plan_params: _,
    } = build_clock_deps_at(
        1_700_000_005_000,
        30_000,
        clock_port::port_substitute::ClockSubstituteServiceState::Operational,
        Vec::new(),
    );
    let tls_mismatch_deps = build_read_quorum_view_deps(
        tls_mismatch_chain_deps,
        clock_deps_tls,
        ReadQuorumViewDepsOverrides::default(),
    );

    // Narrowed scope omitting InspectReferenceTier
    let narrowed_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        allowed_operations: Some(std::collections::BTreeSet::from([
            ChainOperation::CurrentSettlementReference,
        ])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..ChainAccessScopeOverrides::default()
    });
    let narrowed_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        access_scope: Some(narrowed_scope),
        ..ChainMemberDeclarationOverrides::default()
    });
    let narrowed_chain_deps = build_chain_call_deps(
        (0_u8..3_u8)
            .map(|ord| {
                build_chain_registered_endpoint(
                    QuorumTestChainPort::healthy(ChainIdentifier::Base, soft_ref),
                    ChainRegisteredEndpointConstructorParamsOverrides {
                        endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                            ChainEndpointOrdinalConstructorParamsOverrides { ordinal: Some(ord) },
                        )),
                        declaration: Some(narrowed_decl.clone()),
                    },
                )
            })
            .collect(),
        ChainCallDepsConstructorParamsOverrides,
    );
    let BuiltClockTestDeps {
        clock_deps: clock_deps_narrow,
        substitute: _sub3,
        clock_plan_params: _,
    } = build_clock_deps_at(
        1_700_000_005_000,
        30_000,
        clock_port::port_substitute::ClockSubstituteServiceState::Operational,
        Vec::new(),
    );
    let narrowed_deps = build_read_quorum_view_deps(
        narrowed_chain_deps,
        clock_deps_narrow,
        ReadQuorumViewDepsOverrides::default(),
    );

    let BuiltQuorumCallPair {
        params: p_tls,
        payload: pl_tls,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: soft_ref,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let BuiltQuorumCallPair {
        params: p_disc_included,
        payload: pl_disc_included,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: soft_ref,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Included,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let p_hard = build_read_quorum_view_params(ReadQuorumViewParamsOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        plan_params: Some(build_plan_for_op(
            ChainIdentifier::Base,
            ChainOperation::CurrentSettlementReference,
            SettlementTierIdentifier::Hard,
            false,
        )),
        input_forms: Some(ChainInputForms::CurrentSettlementReference(
            build_current_settlement_reference_input_forms(
                CurrentSettlementReferenceInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    target_settlement_tier: Some(SettlementTierIdentifier::Hard),
                    ..CurrentSettlementReferenceInputFormsOverrides::default()
                },
            ),
        )),
        clock_identifier: Some(ClockIdentifier::OsClock),
        clock_plan_params: Some(clock_plan),
        tau_soft_seconds: Some(30),
    });
    let soft_pinned_obs = build_keyed_obs_context(
        soft_ref,
        1_700_000_000_500,
        1_700_000_000_000,
        IdempotencyScopeKind::StageExecution,
    );
    let pl_soft_pinned = build_read_quorum_view_payload(ReadQuorumViewPayloadOverrides {
        observation_context: Some(soft_pinned_obs),
        reference_selection: Some(QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(soft_ref),
        }),
        query: Some(QuorumReadQuery::SettlementHead),
        chain_pq_proof_companion: Some(None),
    });
    let deficit = match VerifiedInsufficientSettlementTier::try_new(
        VerifiedInsufficientSettlementTierConstructorParams {
            reference: soft_ref,
            required_minimum_tier: SettlementTierIdentifier::Hard,
        },
    ) {
        Ok(d) => d,
        Err(err) => unreachable!("soft < hard builds valid deficit: {err}"),
    };

    // Act
    let tls_res = poll_to_ready(read_quorum_view(
        &tls_mismatch_deps,
        p_tls.clone(),
        pl_tls.clone(),
    ));
    let scope_res = poll_to_ready(read_quorum_view(&narrowed_deps, p_tls, pl_tls));
    let disc_included_res = poll_to_ready(read_quorum_view(
        &healthy_deps,
        p_disc_included,
        pl_disc_included,
    ));
    let pinned_tier_res = poll_to_ready(read_quorum_view(&healthy_deps, p_hard, pl_soft_pinned));

    // Assert
    assert_eq!(
        tls_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::ChainAcceptance(Box::new(
                ChainCompositionRefusal::TlsTransportProfileDisagreement {
                    expected_profile: base_decl.service_capabilities().tls_profile_form(),
                    actual_profile: alt_tls_profile,
                }
            ))
        )))
    );
    assert_eq!(
        scope_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::ChainAcceptance(Box::new(
                ChainCompositionRefusal::HolderScopeWideningRefused {
                    slot: ChainAcceptanceSlot::HolderAccessScope,
                    operation: ChainOperation::CurrentSettlementReference,
                }
            ))
        )))
    );
    assert_eq!(
        disc_included_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::ChainAcceptance(Box::new(
                ChainCompositionRefusal::InsufficientSettlementTier {
                    slot: ChainAcceptanceSlot::SettlementTier,
                    attempted_tier: SettlementTierIdentifier::Included,
                    required_floor: SettlementTierIdentifier::Soft,
                }
            ))
        )))
    );
    assert_eq!(
        pinned_tier_res,
        Err(QuorumViewError::Chain(Box::new(ChainError::from_valid(
            ChainValidErrorParams {
                envelope: ChainValidFailureEnvelope::QuorumRefusal {
                    disposition: ChainPreEffectDisposition::ValueRefusal,
                    quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                        refusal: ValidChainQuorumRefusal::InsufficientTier {
                            operation: ChainOperation::CurrentSettlementReference,
                            deficit,
                        },
                    }),
                    recovered_input: None,
                },
                observation_context: Some(soft_pinned_obs),
            }
        ))))
    );
} // pre_fanout_chain_acceptance_tls_uniformity_and_pinned_tier_floor_fail_closed
