//! Unit tests proving caller-input, least-authority scope violation, and insufficient-view-agreement refusals for [`super::read_quorum_view`]; sibling `test_*.rs` modules prove the remaining branches.

use std::num::NonZeroU8;

use boundary_wrappers::idempotency_primitives::{ChildIdempotencyKeyParams, IdempotencyScopeKind};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, EvmBytes20PrincipalView,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier, build_deployment_id, build_principal_id,
};

use crate::call::{ChainEndpointOrdinalConstructorParamsOverrides, build_chain_endpoint_ordinal};
use crate::declaration::ChainOperation;
use crate::error::{
    ChainAccessScopeTarget, ChainError, ChainPreEffectDisposition, ChainQuorumRefusal,
    ChainValidErrorParams, ChainValidFailureEnvelope, ChainVerifiedScopeRejection,
    ChainVerifiedScopeRejectionConstructorParams, ValidChainQuorumRefusal,
    ValidChainQuorumRefusalParams, VerifiedInsufficientQuorumAgreement,
    VerifiedInsufficientQuorumAgreementConstructorParams,
};
use crate::ledger_views::{
    AttemptContextOverrides, ChainIdentifier, ChainLedgerViewError, ChainReadObservationContext,
    MAX_AUTHORIZATION_BATCH_PAGE_ITEMS, ValidatedChainReadObservationContextParams,
    build_attempt_context,
};

use super::interface::{
    BuiltQuorumCallPair, BuiltQuorumTestDeps, QuorumReadQuery, QuorumReferenceSelection,
    QuorumViewError,
};
use super::read_quorum_view;
use super::test_fixture::{QuorumPortBehavior, QuorumTestChainPort, poll_to_ready};
use super::test_fixture_helpers::{
    QuorumTestCallParams, build_ct_attempt_context, build_full_declaration,
    build_params_and_payload, build_quorum_deps_with_clock, build_ref_at,
};

/// Covers: XA-06@v3, BS36, BRANCH-QUORUM-CALLER-INPUT-OR-INSUFFICIENT-VIEW-AGREEMENT-REFUSAL
/// Contract: read_quorum_view surfaces ChainLedgerViewError when AuthorizationEvaluationBatchRequest::try_new rejects empty/invalid batch inputs, surfaces caller AccessScopeViolation unchanged when all endpoints refuse the caller contract, and returns InsufficientReachableAgreement when transport failures during primary fan-out leave fewer than 2 agreeing peers.
/// Arrange: 3-endpoint Base pools tested with (a) max_page_items = 0 AuthorizationBatch, (b) disallowed entitlement contract principal under RegistryBoundDefaultsOnly, and (c) 2 endpoints failing with TransportFailureOnPrimaryQuery.
/// Act: invoke read_quorum_view across all three cases.
/// Assert: invalid batch returns LedgerViews(CollectionCountOutOfBounds), disallowed contract returns Chain(AccessScopeViolation), and primary transport failure returns Chain(PreEffectFailure, InsufficientReachableAgreement).
#[test]
fn caller_input_scope_violation_and_insufficient_view_agreement_fail_closed() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let BuiltQuorumTestDeps {
        deps: healthy_deps,
        substitute: _sub1,
        clock_plan_params: clock_plan,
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
    let BuiltQuorumTestDeps {
        deps: primary_fault_deps,
        substitute: _sub2,
        clock_plan_params: _,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::with_behavior(
                ChainIdentifier::Base,
                QuorumPortBehavior::TransportFailureOnPrimaryQuery { head: base_ref },
            ),
            QuorumTestChainPort::with_behavior(
                ChainIdentifier::Base,
                QuorumPortBehavior::TransportFailureOnPrimaryQuery { head: base_ref },
            ),
        ],
        1_700_000_005_000,
        30_000,
    );

    let BuiltQuorumCallPair {
        params: p_batch,
        payload: pl_batch,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::EvaluateAuthorizationBatch,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::AuthorizationBatch {
            contexts: vec![build_attempt_context(AttemptContextOverrides {
                settlement_reference: Some(base_ref),
                ..AttemptContextOverrides::default()
            })],
            page_offset: 0,
            max_page_items: 0,
        },
        companion: None,
    });

    let disallowed_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xEE_u8; 20],
        })),
    });
    let BuiltQuorumCallPair {
        params: p_scope,
        payload: pl_scope,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::EvaluateAuthorization,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::SingleAuthorization {
            attempt_context: build_ct_attempt_context(base_ref, disallowed_contract.clone()),
        },
        companion: None,
    });
    let scope_base_obs = pl_scope.observation_context;
    let scope_parent_key = match scope_base_obs.stage_idempotency_key() {
        Some(key) => key,
        None => unreachable!("test fixture supplies stage_idempotency_key"),
    };
    let scope_child_scope = p_scope.plan_params.observation_correlation_scope().map_or(
        IdempotencyScopeKind::InnerFamilyCall,
        boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind::into_scope_kind,
    );
    let ord_0 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(0),
    });
    let scope_child_key = match scope_parent_key.derive_child(ChildIdempotencyKeyParams {
        child_scope_kind: scope_child_scope,
        child_identity_label: format!("quorum:query:ep:{}", ord_0.index()).as_bytes(),
        issued_at_unix_millis: scope_base_obs.observed_at_unix_millis(),
    }) {
        Ok(k) => k,
        Err(err) => unreachable!("valid child key derivation: {err}"),
    };
    let expected_scope_child_obs =
        ChainReadObservationContext::from_validated(ValidatedChainReadObservationContextParams {
            observation_clock: scope_base_obs.observation_clock(),
            stage_idempotency_key: Some(scope_child_key),
            fencing_token: scope_base_obs.fencing_token(),
            input_fingerprint: scope_base_obs.input_fingerprint(),
        });
    let base_decl = build_full_declaration(ChainIdentifier::Base);
    let scope_rejection =
        match ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: base_decl.access_scope().clone(),
            target: ChainAccessScopeTarget::DisallowedContract {
                contract: disallowed_contract,
                registry_contract: base_decl.service_capabilities().registry_contract().clone(),
                adapter_registry_contract: base_decl
                    .service_capabilities()
                    .adapter_registry_contract()
                    .clone(),
            },
        }) {
            Ok(r) => r,
            Err(err) => unreachable!("disallowed contract builds valid scope rejection: {err}"),
        };
    let expected_scope_err = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::ScopeViolation {
            operation: ChainOperation::EvaluateAuthorization,
            rejection: scope_rejection,
            recovered_input: None,
        },
        observation_context: Some(expected_scope_child_obs),
    });

    let BuiltQuorumCallPair {
        params: p_dep,
        payload: pl_dep,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::ReadDeploymentAndLocators,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::DeploymentAndLocators {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        companion: None,
    });
    let expected_dep_obs = pl_dep.observation_context;
    let fault_counts = match VerifiedInsufficientQuorumAgreement::try_new(
        VerifiedInsufficientQuorumAgreementConstructorParams {
            configured_endpoint_count: 3,
            reachable_endpoint_count: 1,
            highest_agreement_count: 1,
        },
    ) {
        Ok(c) => c,
        Err(err) => unreachable!("valid insufficient agreement counts: {err}"),
    };
    let expected_fault_err = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition: ChainPreEffectDisposition::PreEffectFailure,
            quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                refusal: ValidChainQuorumRefusal::InsufficientAgreement {
                    chain_identifier: ChainIdentifier::Base,
                    operation: ChainOperation::ReadDeploymentAndLocators,
                    counts: fault_counts,
                },
            }),
            recovered_input: None,
        },
        observation_context: Some(expected_dep_obs),
    });
    let _ = NonZeroU8::MIN;

    // Act
    let batch_res = poll_to_ready(read_quorum_view(&healthy_deps, p_batch, pl_batch));
    let scope_res = poll_to_ready(read_quorum_view(&healthy_deps, p_scope, pl_scope));
    let fault_res = poll_to_ready(read_quorum_view(&primary_fault_deps, p_dep, pl_dep));

    // Assert
    assert_eq!(
        batch_res,
        Err(QuorumViewError::LedgerViews(Box::new(
            ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
                actual_items: 0,
            }
        )))
    );
    assert_eq!(
        scope_res,
        Err(QuorumViewError::Chain(Box::new(expected_scope_err)))
    );
    assert_eq!(
        fault_res,
        Err(QuorumViewError::Chain(Box::new(expected_fault_err)))
    );
} // caller_input_scope_violation_and_insufficient_view_agreement_fail_closed
