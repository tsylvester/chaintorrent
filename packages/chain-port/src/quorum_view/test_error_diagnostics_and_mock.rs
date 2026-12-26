//! Unit tests proving `QuorumViewError` / `QuorumViewValidationError` diagnostics, `ChainSafeRecoveryAction` mapping, `Error::source` downcasts, and `mock_read_quorum_view`.

use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use clock_port::acceptance::ClockCompositionRefusal;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockOperationKind,
    ClockRequestForm,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdentityError,
    EntitlementIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    SettlementTierIdentifier, build_deployment_id, build_entitlement_id, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::acceptance::ChainCompositionRefusal;
use crate::declaration::{ChainOperation, MIN_QUORUM_ENDPOINT_COUNT};
use crate::error::{
    ChainError, ChainErrorInvariantViolation, ChainReceiptSlot, ChainSafeRecoveryAction,
    ChainValidErrorParams, ChainValidFailureEnvelope,
};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, AttemptContextOverrides, ChainIdentifier,
    ChainLedgerViewError, build_archive_envelope_lookup_key, build_attempt_context,
};
use crate::port::{AssetLedgerQueryTarget, ChainProofVerificationOutcome};

use super::interface::{
    BackwardClockRegressionDetail, BuiltQuorumTestDeps, LicenseWindowClampedExpiredDetail,
    QuorumQueryKind, QuorumReadQuery, QuorumReferenceSelection, QuorumVerifiedOutput,
    QuorumViewError, QuorumViewValidationError, ReadQuorumViewFn,
};
use super::mock::{
    BackwardClockRegressionDetailOverrides, LicenseWindowClampedExpiredDetailOverrides,
    ReadQuorumViewParamsOverrides, ReadQuorumViewPayloadOverrides,
    build_backward_clock_regression_detail, build_license_window_clamped_expired_detail,
    build_read_quorum_view_params, build_read_quorum_view_payload, mock_read_quorum_view,
};
use super::test_fixture::{QuorumTestChainPort, poll_to_ready};
use super::test_fixture_helpers::{build_quorum_deps_with_clock, build_ref_at};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06@v3, BS36, BRANCH-VALIDATION-AND-QUORUM-ERROR-DIAGNOSTICS
/// Contract: QuorumViewError and QuorumViewValidationError satisfy size_of < 128 bytes and Send + Sync + 'static, map every error arm to its exact ChainSafeRecoveryAction, render secret-free Display text, and expose Error::source with intact downcast fidelity.
/// Arrange: QuorumViewError instances across every variant (Validation, Chain, LedgerViews, ChainInvariant, Clock ValueRefusal vs PreEffectFailure, ClockDeclaration, IdempotencyPrimitives, BackwardClockRegression, LicenseWindowClampedExpired) plus boxed Validation source variants.
/// Act: check size_of, Send + Sync + 'static, recovery_action(), Display text, and Error::source downcasts.
/// Assert: every error type is < 128 bytes, every variant maps to its documented ChainSafeRecoveryAction, Display renders canonical names, and Error::source returns Some for wrapped errors and None for local variants.
#[test]
fn quorum_and_validation_errors_expose_recovery_actions_display_and_sources() {
    // Arrange
    assert_send_sync_static::<QuorumViewValidationError>();
    assert_send_sync_static::<QuorumViewError>();
    assert!(size_of::<QuorumViewValidationError>() < 128);
    assert!(size_of::<QuorumViewError>() < 128);

    let val_dep = QuorumViewValidationError::DeploymentIdentity(Box::new(
        DeploymentIdentityError::ZeroDeploymentId,
    ));
    let val_chain_acc = QuorumViewValidationError::ChainAcceptance(Box::new(
        ChainCompositionRefusal::ArchiveReadPermissionDenied {
            chain: ChainIdentifier::Base,
        },
    ));
    let val_clock_acc = QuorumViewValidationError::ClockAcceptance(Box::new(
        ClockCompositionRefusal::RequestedFormNotDeclared {
            member: ClockIdentifier::OsClock,
            requested_form: ClockRequestForm::WallClockSample,
        },
    ));
    let chain_err = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::ReceiptForm {
            member: Some(ChainIdentifier::Base),
            operation: ChainOperation::CurrentSettlementReference,
            slot: ChainReceiptSlot::Input(crate::declaration::ChainInputSlot::TargetSettlementTier),
            declaration_error: None,
            recovered_input: None,
        },
        observation_context: None,
    });
    let clock_val_err = ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::ValueRefusal,
        cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot: ClockProductSlot::RequestInput,
        }),
    });
    let clock_pre_err = ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::PreEffectFailure,
        cause: ClockErrorCause::from_member_error(ClockDeclarationError::ZeroWallClockTimestamp),
    });
    let bwd_detail: BackwardClockRegressionDetail =
        build_backward_clock_regression_detail(BackwardClockRegressionDetailOverrides::default());
    let lic_detail: LicenseWindowClampedExpiredDetail = build_license_window_clamped_expired_detail(
        LicenseWindowClampedExpiredDetailOverrides::default(),
    );

    let err_val = QuorumViewError::Validation(Box::new(val_dep.clone()));
    let err_chain = QuorumViewError::Chain(Box::new(chain_err));
    let err_ledger = QuorumViewError::LedgerViews(Box::new(ChainLedgerViewError::ZeroTimestamp));
    let err_inv = QuorumViewError::ChainInvariant(
        ChainErrorInvariantViolation::QuorumEndpointCountsInconsistent,
    );
    let err_clock_val = QuorumViewError::Clock(Box::new(clock_val_err));
    let err_clock_pre = QuorumViewError::Clock(Box::new(clock_pre_err));
    let err_clock_decl =
        QuorumViewError::ClockDeclaration(Box::new(ClockDeclarationError::ZeroFreshnessWindow));
    let err_idemp =
        QuorumViewError::IdempotencyPrimitives(IdempotencyPrimitiveError::EmptyChildIdentityLabel);
    let err_bwd = QuorumViewError::BackwardClockRegression(Box::new(bwd_detail));
    let err_lic = QuorumViewError::LicenseWindowClampedExpired(Box::new(lic_detail));

    // Act
    let clock_plan_msg = QuorumViewValidationError::ClockPlanRequiresFreshnessCheck {
        actual_operation: ClockOperationKind::WallClockSample,
    }
    .to_string();
    let clock_acc_msg = QuorumViewValidationError::ClockAcceptance(Box::new(
        ClockCompositionRefusal::InsufficientGrantedAuthority {
            member: ClockIdentifier::OsClock,
            granted_scope: ClockAuthorityScope::WallClockReadOnly,
            required_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
        },
    ))
    .to_string();
    let bwd_msg = err_bwd.to_string();
    let lic_msg = err_lic.to_string();

    // Assert
    assert!(val_dep.source().is_some());
    assert!(val_chain_acc.source().is_some());
    assert!(val_clock_acc.source().is_some());
    assert!(
        QuorumViewValidationError::ClockPlanRequiresFreshnessCheck {
            actual_operation: ClockOperationKind::WallClockSample,
        }
        .source()
        .is_none()
    );
    assert!(clock_plan_msg.contains("wall_clock_sample"));
    assert!(clock_acc_msg.contains("clock"));

    assert_eq!(
        err_val.recovery_action(),
        ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
    );
    assert_eq!(
        err_chain.recovery_action(),
        ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
    );
    assert_eq!(
        err_ledger.recovery_action(),
        ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
    );
    assert_eq!(
        err_inv.recovery_action(),
        ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
    );
    assert_eq!(
        err_clock_val.recovery_action(),
        ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
    );
    assert_eq!(
        err_clock_pre.recovery_action(),
        ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
    );
    assert_eq!(
        err_clock_decl.recovery_action(),
        ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
    );
    assert_eq!(
        err_idemp.recovery_action(),
        ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
    );
    assert_eq!(
        err_bwd.recovery_action(),
        ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
    );
    assert_eq!(
        err_lic.recovery_action(),
        ChainSafeRecoveryAction::VerifyOnChainResourceState
    );

    assert!(err_val.source().is_some());
    assert!(err_chain.source().is_some());
    assert!(err_ledger.source().is_some());
    assert!(err_inv.source().is_some());
    assert!(err_clock_val.source().is_some());
    assert_eq!(
        err_clock_pre
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .and_then(|c| c.downcast_member_source::<ClockDeclarationError>()),
        Some(&ClockDeclarationError::ZeroWallClockTimestamp)
    );
    assert!(err_clock_decl.source().is_some());
    assert!(err_idemp.source().is_some());
    assert!(err_bwd.source().is_none());
    assert!(err_lic.source().is_none());
    assert!(bwd_msg.contains("backward"));
    assert!(lic_msg.contains("license"));
} // quorum_and_validation_errors_expose_recovery_actions_display_and_sources

/// Covers: XA-06@v3, BS36, BRANCH-TEST-SUPPORT-MOCK-READ-QUORUM-VIEW
/// Contract: mock_read_quorum_view satisfies ReadQuorumViewFn and returns chain- and query-matched 3-of-3 ReadQuorumViewSuccessReturn values across all eleven QuorumReadQuery variants on Base and Chain_PQ.
/// Arrange: ReadQuorumViewDeps and all eleven QuorumReadQuery variants across both Base and Chain_PQ.
/// Act: invoke mock_read_quorum_view through ReadQuorumViewFn across all eleven variants on Base and Chain_PQ.
/// Assert: every call resolves immediately to Ok(ReadQuorumViewSuccessReturn) with 3 agreeing ordinals, matching output kind, BaseReceiptEvents on Base StateAndEventProofs, and ChainPqBundle + Some(proofs) on Chain_PQ proof-bearing reads.
#[test]
fn mock_read_quorum_view_matches_fn_signature_across_all_eleven_queries_and_chains() {
    // Arrange
    let base_head = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let BuiltQuorumTestDeps {
        deps,
        substitute: _sub,
        clock_plan_params: _clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_head),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_head),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_head),
        ],
        1_700_000_005_000,
        30_000,
    );
    let mock_fn: ReadQuorumViewFn = mock_read_quorum_view;
    let mut outcomes = Vec::new();

    // Act
    for chain in [ChainIdentifier::Base, ChainIdentifier::ChainPq] {
        let chain_ref = build_ref_at(
            chain,
            200,
            SettlementTierIdentifier::Soft,
            1_700_000_000,
            0x21,
        );
        let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(chain.principal_form()),
            ..PrincipalIdConstructorParamsOverrides::default()
        });
        let entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(chain.entitlement_form()),
            ..EntitlementIdConstructorParamsOverrides::default()
        });
        let queries = [
            QuorumReadQuery::SettlementHead,
            QuorumReadQuery::ReferenceTierInspection,
            QuorumReadQuery::SingleAuthorization {
                attempt_context: build_attempt_context(AttemptContextOverrides {
                    settlement_reference: Some(chain_ref),
                    ..AttemptContextOverrides::default()
                }),
            },
            QuorumReadQuery::AuthorizationBatch {
                contexts: vec![build_attempt_context(AttemptContextOverrides {
                    settlement_reference: Some(chain_ref),
                    ..AttemptContextOverrides::default()
                })],
                page_offset: 0,
                max_page_items: 1,
            },
            QuorumReadQuery::DeploymentAndLocators {
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
            },
            QuorumReadQuery::AssetSupplyAndParameterSets {
                target: AssetLedgerQueryTarget::AssetRoot {
                    asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        ..MerkleRootConstructorParamsOverrides::default()
                    }),
                    root_product: None,
                },
            },
            QuorumReadQuery::EntitlementTransitionsAndLocks {
                entitlement_contract: principal.clone(),
                entitlement_id: entitlement,
                target_interval: None,
            },
            QuorumReadQuery::GrantRequestsBatch {
                include_closed_requests: true,
                asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides::default()),
                requester_filter: None,
                page_offset: 0,
                max_page_items: 4,
            },
            QuorumReadQuery::AccountAndEnvelopeKeys {
                suite_filter: None,
                account_principal: principal,
            },
            QuorumReadQuery::StateAndEventProofs {
                state_slot_queries: Vec::new(),
                event_log_queries: Vec::new(),
                supplied_proof_bundle: None,
            },
            QuorumReadQuery::ArchiveEnvelopeRecovery {
                lookup_key: build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
                    chain_identifier: Some(chain),
                    ..ArchiveEnvelopeLookupKeyOverrides::default()
                }),
            },
        ];

        for query in queries {
            let expected_kind = query.query_kind();
            let params = build_read_quorum_view_params(ReadQuorumViewParamsOverrides {
                chain_identifier: Some(chain),
                ..ReadQuorumViewParamsOverrides::default()
            });
            let payload = build_read_quorum_view_payload(ReadQuorumViewPayloadOverrides {
                reference_selection: Some(QuorumReferenceSelection::PinnedCheckpoint {
                    reference: Box::new(chain_ref),
                }),
                query: Some(query),
                ..ReadQuorumViewPayloadOverrides::default()
            });
            let outcome = poll_to_ready(mock_fn(&deps, params, payload));
            outcomes.push((chain, chain_ref, expected_kind, outcome));
        }
    }

    // Assert
    assert_eq!(outcomes.len(), 22);
    for (chain, chain_ref, expected_kind, outcome) in outcomes {
        let success = match outcome {
            Ok(s) => s,
            Err(err) => unreachable!("mock_read_quorum_view returned Err: {err}"),
        };
        assert_eq!(success.chain_identifier, chain);
        assert_eq!(success.agreed_reference, chain_ref);
        assert_eq!(success.configured_endpoint_count, MIN_QUORUM_ENDPOINT_COUNT);
        assert_eq!(success.reachable_endpoint_count, MIN_QUORUM_ENDPOINT_COUNT);
        assert_eq!(success.agreeing_ordinals.len(), 3);
        assert_eq!(success.endpoint_observations.len(), 3);
        assert_eq!(success.verified_output.query_kind(), expected_kind);
        if expected_kind == QuorumQueryKind::StateAndEventProofs {
            match &success.verified_output {
                QuorumVerifiedOutput::StateAndEventProofs(out) => match chain {
                    ChainIdentifier::Base => {
                        assert!(matches!(
                            out.verification,
                            ChainProofVerificationOutcome::BaseReceiptEvents { .. }
                        ));
                        assert!(success.verified_chain_pq_proofs.is_none());
                    }
                    ChainIdentifier::ChainPq => {
                        assert!(matches!(
                            out.verification,
                            ChainProofVerificationOutcome::ChainPqBundle(_)
                        ));
                        assert!(success.verified_chain_pq_proofs.is_some());
                    }
                },
                QuorumVerifiedOutput::SettlementHead(_)
                | QuorumVerifiedOutput::ReferenceTierInspection(_)
                | QuorumVerifiedOutput::SingleAuthorization(_)
                | QuorumVerifiedOutput::AuthorizationBatch(_)
                | QuorumVerifiedOutput::DeploymentAndLocators(_)
                | QuorumVerifiedOutput::AssetSupplyAndParameterSets(_)
                | QuorumVerifiedOutput::EntitlementTransitionsAndLocks(_)
                | QuorumVerifiedOutput::GrantRequestsBatch(_)
                | QuorumVerifiedOutput::AccountAndEnvelopeKeys(_)
                | QuorumVerifiedOutput::ArchiveEnvelopeRecovery(_) => {
                    unreachable!("mock StateAndEventProofs output must match query kind")
                }
            }
        } else {
            let expect_proofs = expected_kind.requires_chain_pq_proof_companion(chain);
            assert_eq!(success.verified_chain_pq_proofs.is_some(), expect_proofs);
        }
    }
} // mock_read_quorum_view_matches_fn_signature_across_all_eleven_queries_and_chains
