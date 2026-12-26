//! Unit tests for [`super::run_chain_port_contract`], [`super::mock_run_chain_port_contract`], and [`super`] error diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::acceptance::{ChainAcceptanceDomain, ChainCompositionRefusal};
use crate::call::ChainCallDepsBuildError;
use crate::declaration::ChainOperation;
use crate::error::ChainDisposition;
use crate::ledger_views::{AuthorizationDecision, AuthorizationDenialReason, ChainIdentifier};
use crate::port::IChainPort;

use super::test::poll_ready;
use super::{
    ChainPortContractDepsOverrides, ChainPortContractFailure, ChainPortContractParamsOverrides,
    ChainPortContractPayloadOverrides, ChainPortContractSummary, ChainPortScenarioSlot,
    ChainPortSubstituteOverrides, ChainPortVerificationProfile, ChainSubstituteActivePosture,
    ChainSubstituteDomain, ChainSubstituteError, ChainSubstituteInitialStateOverrides,
    ChainSubstituteMemberError, ChainSubstituteTable, ChainSubstituteTransferStage,
    HardOrSettledTier, RunChainPortContractFn, build_chain_port_contract_deps,
    build_chain_port_contract_params, build_chain_port_contract_payload,
    build_chain_port_substitute, build_chain_substitute_initial_state,
    mock_run_chain_port_contract, run_chain_port_contract,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06@v3, EC-08, BRANCH-PORT-CONTRACT-PASS-AND-MOCK
/// Contract: run_chain_port_contract passes DeterministicFullMatrix across both Base and Chain_PQ substitutes, passes LiveServiceSubset with a narrowed scenario set, and mock_run_chain_port_contract matches RunChainPortContractFn.
/// Arrange: Base and Chain_PQ ChainPortSubstitute handles behind Arc<dyn IChainPort>, full-matrix deps/params/payloads, plus LiveServiceSubset params.
/// Act: invoke run_chain_port_contract (Base full, Chain_PQ full, Base live subset) and mock_run_chain_port_contract through RunChainPortContractFn, and format ChainPortContractDeps via Debug.
/// Assert: every call returns Ok with exact ChainPortContractSummary counts (1 pre-fold check, 12 post-admission operations, 12 idempotent replays, and matching scenario_slots_verified), and ChainPortContractDeps Debug formats metadata without adapter handles.
#[test]
fn port_contract_runner_passes_base_chain_pq_live_subset_and_mock() {
    // Arrange
    let runner_fn: RunChainPortContractFn = run_chain_port_contract;
    let mock_fn: RunChainPortContractFn = mock_run_chain_port_contract;

    let base_port: Arc<dyn IChainPort> =
        Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            ..Default::default()
        }));
    let base_deps = build_chain_port_contract_deps(
        Arc::clone(&base_port),
        ChainPortContractDepsOverrides {
            expected_chain: Some(ChainIdentifier::Base),
            ..Default::default()
        },
    );
    let base_params = build_chain_port_contract_params(ChainPortContractParamsOverrides {
        expected_chain: Some(ChainIdentifier::Base),
        verification_profile: Some(ChainPortVerificationProfile::DeterministicFullMatrix),
        ..Default::default()
    });
    let base_payload = build_chain_port_contract_payload(ChainPortContractPayloadOverrides {
        expected_chain: Some(ChainIdentifier::Base),
        ..Default::default()
    });

    let pq_port: Arc<dyn IChainPort> =
        Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..Default::default()
        }));
    let pq_deps = build_chain_port_contract_deps(
        pq_port,
        ChainPortContractDepsOverrides {
            expected_chain: Some(ChainIdentifier::ChainPq),
            ..Default::default()
        },
    );
    let pq_params = build_chain_port_contract_params(ChainPortContractParamsOverrides {
        expected_chain: Some(ChainIdentifier::ChainPq),
        verification_profile: Some(ChainPortVerificationProfile::DeterministicFullMatrix),
        ..Default::default()
    });
    let pq_payload = build_chain_port_contract_payload(ChainPortContractPayloadOverrides {
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..Default::default()
    });

    let subset_slots = BTreeSet::from([
        ChainPortScenarioSlot::PreFoldUnreachable,
        ChainPortScenarioSlot::SettledTierMonotonic,
    ]);
    let subset_params = build_chain_port_contract_params(ChainPortContractParamsOverrides {
        expected_chain: Some(ChainIdentifier::Base),
        verification_profile: Some(ChainPortVerificationProfile::LiveServiceSubset),
        required_scenarios: Some(subset_slots.clone()),
    });
    let subset_payload = build_chain_port_contract_payload(ChainPortContractPayloadOverrides {
        expected_chain: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let mock_payload = build_chain_port_contract_payload(Default::default());

    // Act
    let base_summary = poll_ready(runner_fn(&base_deps, base_params.clone(), base_payload))
        .expect("Base full-matrix port contract passes");
    let pq_summary = poll_ready(runner_fn(&pq_deps, pq_params, pq_payload))
        .expect("Chain_PQ full-matrix port contract passes");
    let subset_summary = poll_ready(runner_fn(&base_deps, subset_params, subset_payload))
        .expect("Base live-service subset passes");
    let mock_summary = poll_ready(mock_fn(&base_deps, base_params, mock_payload))
        .expect("mock_run_chain_port_contract passes");
    let deps_debug = format!("{base_deps:?}");

    // Assert
    assert_eq!(
        base_summary,
        ChainPortContractSummary {
            chain_identifier: ChainIdentifier::Base,
            pre_fold_checks_verified: 1,
            post_admission_operations_verified: 12,
            scenario_slots_verified: ChainPortScenarioSlot::ALL.len(),
            idempotent_replays_verified: 12,
        }
    );
    assert_eq!(
        pq_summary,
        ChainPortContractSummary {
            chain_identifier: ChainIdentifier::ChainPq,
            pre_fold_checks_verified: 1,
            post_admission_operations_verified: 12,
            scenario_slots_verified: ChainPortScenarioSlot::ALL.len(),
            idempotent_replays_verified: 12,
        }
    );
    assert_eq!(
        subset_summary,
        ChainPortContractSummary {
            chain_identifier: ChainIdentifier::Base,
            pre_fold_checks_verified: 1,
            post_admission_operations_verified: 12,
            scenario_slots_verified: subset_slots.len(),
            idempotent_replays_verified: 12,
        }
    );
    assert_eq!(
        mock_summary,
        ChainPortContractSummary {
            chain_identifier: ChainIdentifier::Base,
            pre_fold_checks_verified: 1,
            post_admission_operations_verified: 12,
            scenario_slots_verified: ChainPortScenarioSlot::ALL.len(),
            idempotent_replays_verified: 12,
        }
    );
    assert!(deps_debug.contains("ChainPortContractDeps"));
    assert!(deps_debug.contains("scenario_ports"));
    assert!(deps_debug.contains(ChainPortScenarioSlot::PreFoldUnreachable.name()));
    assert!(!deps_debug.contains("active_port"));
    assert!(!deps_debug.contains("ChainPortSubstitute"));
} // port_contract_runner_passes_base_chain_pq_live_subset_and_mock

/// Covers: XA-06@v3, EC-08, BRANCH-PORT-CONTRACT-SCENARIO-OR-PRE-FOLD-FAILURE, BRANCH-PORT-CONTRACT-POST-ADMISSION-REPLAY-OR-SCENARIO-FAILURE
/// Contract: run_chain_port_contract fails closed with MissingScenarioPort when a required slot is absent, PreFoldDeclarationUnexpectedOutcome when active_port rejects pre-fold discovery, and ScenarioExpectationViolated when a scenario port returns the wrong outcome.
/// Arrange: deps missing PreFoldUnreachable, deps with TransportUnavailable active_port, and deps assigning a healthy substitute into PostAdmissionTransportFault.
/// Act: invoke run_chain_port_contract on each broken configuration.
/// Assert: exact ChainPortContractFailure variants match MissingScenarioPort, PreFoldDeclarationUnexpectedOutcome, and ScenarioExpectationViolated.
#[test]
fn port_contract_runner_fails_closed_on_missing_slot_pre_fold_or_scenario_violation() {
    // Arrange
    let healthy_base: Arc<dyn IChainPort> =
        Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            ..Default::default()
        }));
    let missing_deps = build_chain_port_contract_deps(
        Arc::clone(&healthy_base),
        ChainPortContractDepsOverrides {
            scenario_ports: Some(BTreeMap::new()),
            ..Default::default()
        },
    );
    let broken_active: Arc<dyn IChainPort> =
        Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
            initial_state: Some(build_chain_substitute_initial_state(
                ChainSubstituteInitialStateOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    active_posture: Some(ChainSubstituteActivePosture::TransportUnavailable),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }));
    let broken_active_deps = build_chain_port_contract_deps(
        broken_active,
        ChainPortContractDepsOverrides {
            expected_chain: Some(ChainIdentifier::Base),
            ..Default::default()
        },
    );
    let mut bad_scenario_deps = build_chain_port_contract_deps(
        Arc::clone(&healthy_base),
        ChainPortContractDepsOverrides {
            expected_chain: Some(ChainIdentifier::Base),
            ..Default::default()
        },
    );
    bad_scenario_deps.scenario_ports.insert(
        ChainPortScenarioSlot::PostAdmissionTransportFault,
        Arc::clone(&healthy_base),
    );
    let params = build_chain_port_contract_params(Default::default());

    // Act
    let err_missing = poll_ready(run_chain_port_contract(
        &missing_deps,
        params.clone(),
        build_chain_port_contract_payload(Default::default()),
    ));
    let err_pre_fold = poll_ready(run_chain_port_contract(
        &broken_active_deps,
        params.clone(),
        build_chain_port_contract_payload(Default::default()),
    ));
    let err_scenario = poll_ready(run_chain_port_contract(
        &bad_scenario_deps,
        params,
        build_chain_port_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        err_missing,
        Err(ChainPortContractFailure::MissingScenarioPort {
            slot: ChainPortScenarioSlot::PreFoldUnreachable,
        })
    );
    assert_eq!(
        err_pre_fold,
        Err(ChainPortContractFailure::PreFoldDeclarationUnexpectedOutcome { slot: None })
    );
    assert_eq!(
        err_scenario,
        Err(ChainPortContractFailure::ScenarioExpectationViolated {
            slot: ChainPortScenarioSlot::PostAdmissionTransportFault,
            operation: ChainOperation::CurrentSettlementReference,
        })
    );
} // port_contract_runner_fails_closed_on_missing_slot_pre_fold_or_scenario_violation

/// Covers: XA-06@v3, EC-08, BRANCH-PORT-CONTRACT-FAILURE-DISPLAY-AND-SOURCE
/// Contract: every ChainPortContractFailure variant stays strictly below 128 bytes, renders secret-free Display text from canonical names, and surfaces Error::source() solely on CallDepsWiringRejected and AcceptanceCheckFailed.
/// Arrange: all nine ChainPortContractFailure variants.
/// Act: inspect size_of, Display output, and Error::source() across all nine variants.
/// Assert: size_of < 128, every Display string is non-empty, CallDepsWiringRejected and AcceptanceCheckFailed return Some(source), and all other variants return None.
#[test]
fn port_contract_failure_formats_secret_free_and_surfaces_exact_sources() {
    // Arrange
    let variants = [
        (
            ChainPortContractFailure::MissingScenarioPort {
                slot: ChainPortScenarioSlot::PreFoldUnreachable,
            },
            "pre_fold_unreachable",
            false,
        ),
        (
            ChainPortContractFailure::PreFoldDeclarationUnexpectedOutcome {
                slot: Some(ChainPortScenarioSlot::PreFoldTlsRejected),
            },
            "pre_fold_tls_rejected",
            false,
        ),
        (
            ChainPortContractFailure::CallDepsWiringRejected {
                source: ChainCallDepsBuildError::EmptyEndpointTable,
            },
            "call deps wiring",
            true,
        ),
        (
            ChainPortContractFailure::AcceptanceCheckFailed {
                operation: ChainOperation::ReadServiceDeclaration,
                source: Box::new(ChainCompositionRefusal::UnknownWireCode {
                    domain: ChainAcceptanceDomain::Domain,
                    wire_code: 0_u8,
                }),
            },
            "read_service_declaration",
            true,
        ),
        (
            ChainPortContractFailure::PostAdmissionOperationFailed {
                operation: ChainOperation::EvaluateAuthorization,
                disposition: ChainDisposition::ValueRefusal,
            },
            "evaluate_authorization",
            false,
        ),
        (
            ChainPortContractFailure::IdempotentReadReplayDrift {
                operation: ChainOperation::ReadDeploymentAndLocators,
            },
            "read_deployment_and_locators",
            false,
        ),
        (
            ChainPortContractFailure::BorrowedSingleUseCustodyCorrupted {
                operation: ChainOperation::EstimateFeeAndResources,
            },
            "estimate_fee_and_resources",
            false,
        ),
        (
            ChainPortContractFailure::ScenarioExpectationViolated {
                slot: ChainPortScenarioSlot::HardTierTransferDestroy,
                operation: ChainOperation::EvaluateAuthorization,
            },
            "hard_tier_transfer_destroy",
            false,
        ),
        (
            ChainPortContractFailure::CounterOverflow,
            "overflowed",
            false,
        ),
    ];

    // Act & Assert
    assert!(std::mem::size_of::<ChainPortContractFailure>() < 128);
    for (failure, expected_substr, expects_source) in variants {
        let rendered = failure.to_string();
        assert!(rendered.contains(expected_substr), "{rendered}");
        assert_eq!(failure.source().is_some(), expects_source);
    }
} // port_contract_failure_formats_secret_free_and_surfaces_exact_sources

/// Covers: XA-06@v3, EC-08, BRANCH-MEMBER-AND-SUBSTITUTE-ERROR-DISPLAY-AND-SOURCE
/// Contract: every variant of ChainSubstituteMemberError and ChainSubstituteError is Send + Sync + 'static, < 128 bytes, formats secret-free Display diagnostics from canonical names, and returns None from Error::source.
/// Arrange: all five ChainSubstituteMemberError variants and all sixteen ChainSubstituteError variants.
/// Act: check trait bounds, byte sizes, Display output, and Error::source() on each variant.
/// Assert: sizes are strictly below 128 bytes, every Display string is non-empty and carries canonical identifiers, and every source() returns None.
#[test]
fn member_and_substitute_errors_display_secret_free_and_stay_under_128_bytes() {
    // Arrange
    assert_send_sync_static::<ChainSubstituteMemberError>();
    assert_send_sync_static::<ChainSubstituteError>();
    let member_errors = [
        (
            ChainSubstituteMemberError::PreFoldTransportTimeout {
                chain: ChainIdentifier::Base,
            },
            "base",
        ),
        (
            ChainSubstituteMemberError::RpcEndpointUnavailable {
                chain: ChainIdentifier::ChainPq,
                operation: ChainOperation::CurrentSettlementReference,
            },
            "current_settlement_reference",
        ),
        (
            ChainSubstituteMemberError::TargetTierNotYetReached {
                chain: ChainIdentifier::Base,
                requested_tier: SettlementTierIdentifier::Hard,
                highest_available_tier: SettlementTierIdentifier::Soft,
            },
            "hard",
        ),
        (
            ChainSubstituteMemberError::UnseededLedgerResource {
                chain: ChainIdentifier::Base,
                operation: ChainOperation::ReadDeploymentAndLocators,
            },
            "read_deployment_and_locators",
        ),
        (
            ChainSubstituteMemberError::EndpointDataCorruption {
                chain: ChainIdentifier::ChainPq,
                operation: ChainOperation::VerifyStateAndEventProofs,
            },
            "verify_state_and_event_proofs",
        ),
    ];
    let sub_errors = [
        (
            ChainSubstituteError::UnknownIdentifierName {
                domain: ChainSubstituteDomain::Domain,
            },
            "substitute_domain",
        ),
        (
            ChainSubstituteError::UnrecognizedWireCode {
                domain: ChainSubstituteDomain::LedgerTable,
                wire_code: 99_u8,
            },
            "substitute_ledger_table",
        ),
        (
            ChainSubstituteError::ChainIdentityMismatch {
                expected_chain: ChainIdentifier::Base,
                actual_chain: ChainIdentifier::ChainPq,
            },
            "chain_pq",
        ),
        (
            ChainSubstituteError::ChainIdNumberMismatch {
                expected_chain_id: 8_453,
                actual_chain_id: 512_001,
            },
            "512001",
        ),
        (
            ChainSubstituteError::InspectionReferenceMismatch {
                expected_height: 100,
                actual_height: 99,
            },
            "100",
        ),
        (
            ChainSubstituteError::TimelineCanonicalSupersededConflict { block_height: 100 },
            "100",
        ),
        (
            ChainSubstituteError::TableCapacityExceeded {
                table: ChainSubstituteTable::DeploymentRecord,
                actual_count: 257,
                max_count: 256,
            },
            "deployment_record",
        ),
        (
            ChainSubstituteError::DuplicateLedgerEntryKey {
                table: ChainSubstituteTable::EntitlementView,
            },
            "entitlement_view",
        ),
        (
            ChainSubstituteError::UnseededAliasTargetRoot,
            "assets_by_root",
        ),
        (
            ChainSubstituteError::NonMonotonicTierTimeline {
                lower_tier: SettlementTierIdentifier::Hard,
                higher_tier: SettlementTierIdentifier::Soft,
            },
            "hard",
        ),
        (
            ChainSubstituteError::BackwardHeadProgressionRefused {
                current_height: 120,
                current_tier: SettlementTierIdentifier::Soft,
                proposed_height: 119,
                proposed_tier: SettlementTierIdentifier::Soft,
            },
            "soft",
        ),
        (
            ChainSubstituteError::FinalizedReferenceReorgForbidden {
                finalized_tier: HardOrSettledTier::Hard,
                block_height: 100,
            },
            "hard",
        ),
        (
            ChainSubstituteError::ReorgReplacementInvalid { block_height: 100 },
            "100",
        ),
        (
            ChainSubstituteError::InvalidTransferStageProgression {
                from_stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
                attempted_stage: ChainSubstituteTransferStage::ObservedPreHardStop,
                observed_tier: SettlementTierIdentifier::Soft,
            },
            "observed_pre_hard_stop",
        ),
        (
            ChainSubstituteError::EvaluationStageMismatch {
                stage: ChainSubstituteTransferStage::ObservedPreHardStop,
                decision: AuthorizationDecision::Denied,
                denial_reason: Some(AuthorizationDenialReason::HandshakeKeyNotAdmitted),
                reached_hard_destruction_tier: false,
            },
            "handshake_key_not_admitted",
        ),
        (
            ChainSubstituteError::RevokedDeviceMissingInAccountState,
            "revoked",
        ),
    ];

    // Act & Assert
    assert!(std::mem::size_of::<ChainSubstituteMemberError>() < 128);
    assert!(std::mem::size_of::<ChainSubstituteError>() < 128);
    for (err, expected) in member_errors {
        let text = err.to_string();
        assert!(text.contains(expected), "{text}");
        assert!(err.source().is_none());
    }
    for (err, expected) in sub_errors {
        let text = err.to_string();
        assert!(text.contains(expected), "{text}");
        assert!(err.source().is_none());
    }
} // member_and_substitute_errors_display_secret_free_and_stay_under_128_bytes
