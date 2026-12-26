//! Unit tests for [`super::run_seed_host_producer_contract`] and [`super::run_seed_host_consumer_contract`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::MerkleCodecKind;
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    SeedHostDeclarationOverrides, SeedHostIdentifier, SeedHostInputSlot, SeedHostObjectRole,
    SeedHostOperationKind, build_seed_host_declaration,
};
use crate::error::{SeedHostDisposition, SeedHostErrorCauseKind};

use super::test::poll_ready;
use super::test_contract_harness_support::{HarnessFaultMode, ReferenceSeedHostHarness};
use super::{
    RunSeedHostConsumerContractFn, RunSeedHostProducerContractFn,
    SeedHostConsumerContractPayloadOverrides, SeedHostConsumerContractSuccessReturnOverrides,
    SeedHostContractCheckKind, SeedHostContractEntryMode, SeedHostContractError,
    SeedHostContractHarnessHandle, SeedHostContractRegressionCaseOverrides,
    SeedHostContractRunnerDepsOverrides, SeedHostContractRunnerParamsOverrides,
    SeedHostProducerContractPayloadOverrides, SeedHostProducerContractSuccessReturnOverrides,
    build_seed_host_consumer_contract_payload, build_seed_host_consumer_contract_success_return,
    build_seed_host_contract_regression_case, build_seed_host_contract_runner_deps,
    build_seed_host_contract_runner_params, build_seed_host_producer_contract_payload,
    build_seed_host_producer_contract_success_return, mock_run_seed_host_consumer_contract,
    mock_run_seed_host_producer_contract, run_seed_host_consumer_contract,
    run_seed_host_producer_contract,
};

/// Covers: SW-03@v4, BRANCH-PRODUCER-CONTRACT-PARAM-REFUSAL-OR-HARNESS-FAILURE
/// Contract: run_seed_host_producer_contract refuses empty entry_modes and proptest_cases == 0 before spawning members, surfaces harness spawn_member errors unchanged, and classifies unexpected member refusals or output mismatches into typed SeedHostContractError variants, with HarnessFaultMode::ALL maintaining strict ascending Ord order.
/// Arrange: a conformant ReferenceSeedHostHarness for EmptyEntryModes and ZeroProptestCases parameter checks, plus FailSpawnMember, RefuseAllPortCalls, and EmitMismatchedOutputOperation fault harnesses alongside HarnessFaultMode::ALL.
/// Act: inspect HarnessFaultMode::ALL ordering, invoke run_seed_host_producer_contract across all five failure configurations, and poll each returned future.
/// Assert: HarnessFaultMode::ALL is strictly ascending under Ord, EmptyEntryModes and ZeroProptestCases fail with 0 spawn_member calls, FailSpawnMember returns HarnessSetup, RefuseAllPortCalls returns UnexpectedCallRefusal, and EmitMismatchedOutputOperation returns OutputConformanceMismatch, each matching its whole expected SeedHostContractError.
#[test]
fn producer_contract_runner_refuses_invalid_params_harness_failures_and_non_conforming_outputs() {
    // Arrange
    let declaration = build_seed_host_declaration(SeedHostDeclarationOverrides::default());
    let base_harness = Arc::new(ReferenceSeedHostHarness::new(
        declaration.clone(),
        HarnessFaultMode::None,
    ));
    let base_handle: SeedHostContractHarnessHandle = base_harness.clone();
    let base_deps =
        build_seed_host_contract_runner_deps(base_handle, SeedHostContractRunnerDepsOverrides);
    let empty_modes_params =
        build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
            entry_modes: Some(BTreeSet::new()),
            ..Default::default()
        });
    let zero_cases_params =
        build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
            proptest_cases: Some(0_u32),
            ..Default::default()
        });
    let spawn_fail_handle: SeedHostContractHarnessHandle = Arc::new(ReferenceSeedHostHarness::new(
        declaration.clone(),
        HarnessFaultMode::FailSpawnMember,
    ));
    let spawn_fail_deps = build_seed_host_contract_runner_deps(
        spawn_fail_handle,
        SeedHostContractRunnerDepsOverrides,
    );
    let refuse_handle: SeedHostContractHarnessHandle = Arc::new(ReferenceSeedHostHarness::new(
        declaration.clone(),
        HarnessFaultMode::RefuseAllPortCalls,
    ));
    let refuse_deps =
        build_seed_host_contract_runner_deps(refuse_handle, SeedHostContractRunnerDepsOverrides);
    let mismatch_handle: SeedHostContractHarnessHandle = Arc::new(ReferenceSeedHostHarness::new(
        declaration,
        HarnessFaultMode::EmitMismatchedOutputOperation,
    ));
    let mismatch_deps =
        build_seed_host_contract_runner_deps(mismatch_handle, SeedHostContractRunnerDepsOverrides);
    let single_case_params =
        build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
            entry_modes: Some(BTreeSet::from([SeedHostContractEntryMode::FamilyCall])),
            proptest_cases: Some(1_u32),
            ..Default::default()
        });

    // Act
    let mut f_empty = run_seed_host_producer_contract(
        &base_deps,
        empty_modes_params,
        build_seed_host_producer_contract_payload(
            SeedHostProducerContractPayloadOverrides::default(),
        ),
    );
    let empty_res = poll_ready(f_empty.as_mut());
    let mut f_zero = run_seed_host_producer_contract(
        &base_deps,
        zero_cases_params,
        build_seed_host_producer_contract_payload(
            SeedHostProducerContractPayloadOverrides::default(),
        ),
    );
    let zero_res = poll_ready(f_zero.as_mut());
    let mut f_spawn = run_seed_host_producer_contract(
        &spawn_fail_deps,
        single_case_params.clone(),
        build_seed_host_producer_contract_payload(
            SeedHostProducerContractPayloadOverrides::default(),
        ),
    );
    let spawn_res = poll_ready(f_spawn.as_mut());
    let mut f_refuse = run_seed_host_producer_contract(
        &refuse_deps,
        single_case_params.clone(),
        build_seed_host_producer_contract_payload(
            SeedHostProducerContractPayloadOverrides::default(),
        ),
    );
    let refuse_res = poll_ready(f_refuse.as_mut());
    let mut f_mismatch = run_seed_host_producer_contract(
        &mismatch_deps,
        single_case_params,
        build_seed_host_producer_contract_payload(
            SeedHostProducerContractPayloadOverrides::default(),
        ),
    );
    let mismatch_res = poll_ready(f_mismatch.as_mut());

    // Assert
    let reversed_faults: Vec<HarnessFaultMode> =
        HarnessFaultMode::ALL.iter().copied().rev().collect();
    let ordered_faults: Vec<HarnessFaultMode> =
        BTreeSet::from_iter(reversed_faults).into_iter().collect();
    assert_eq!(ordered_faults, HarnessFaultMode::ALL);
    for pair in HarnessFaultMode::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(base_harness.spawn_count(), 0);
    assert_eq!(empty_res, Err(SeedHostContractError::EmptyEntryModes));
    assert_eq!(zero_res, Err(SeedHostContractError::ZeroProptestCases));
    assert_eq!(
        spawn_res,
        Err(SeedHostContractError::HarnessSetup {
            detail: String::from("injected spawn_member failure"),
        })
    );
    assert_eq!(
        refuse_res,
        Err(SeedHostContractError::UnexpectedCallRefusal {
            entry_mode: SeedHostContractEntryMode::FamilyCall,
            check_kind: SeedHostContractCheckKind::AcceptedFreshOutputConformance,
            operation: SeedHostOperationKind::PinCustody,
            disposition: SeedHostDisposition::ValueRefusal,
            cause_kind: SeedHostErrorCauseKind::RefusalDetail,
            detail: String::from("member refused accepted stage invocation"),
        })
    );
    assert_eq!(
        mismatch_res,
        Err(SeedHostContractError::OutputConformanceMismatch {
            entry_mode: SeedHostContractEntryMode::FamilyCall,
            check_kind: SeedHostContractCheckKind::AcceptedFreshOutputConformance,
            operation: SeedHostOperationKind::PinCustody,
            detail: String::from(
                "output operation_kind disagreed with computed SeedHostOutputForm"
            ),
        })
    );
} // producer_contract_runner_refuses_invalid_params_harness_failures_and_non_conforming_outputs

/// Covers: SW-03@v4, BRANCH-PRODUCER-CONTRACT-STATEFUL-CONFORMANCE-VERIFIED@v2
/// Contract: run_seed_host_producer_contract replays persisted regression recipes, pre-generates Send-safe seeded proptest samples, executes stateful custody lifecycles and idempotent Fresh/ResumeByKey replays across FamilyCall and DirectPort, and verifies every emitted product wrapper through its owning receipt decoder.
/// Arrange: a conformant ReferenceSeedHostHarness, two SeedHostContractRegressionCase recipes (Ciphertext PinCustody with single-use ticket seed and Sidecar PinCustody), and SeedHostContractRunnerParams enabling both FamilyCall and DirectPort with 2 seeded proptest cases.
/// Act: format SeedHostContractRunnerDeps via Debug, run run_seed_host_producer_contract, and invoke mock_run_seed_host_producer_contract through RunSeedHostProducerContractFn.
/// Assert: SeedHostContractRunnerDeps Debug reports member_id "owned", run_seed_host_producer_contract resolves to Ok with member_id Owned and cases_verified >= 10, and mock_run_seed_host_producer_contract resolves to its default success return.
#[test]
fn producer_contract_runner_verifies_stateful_custody_lifecycles_and_idempotent_replays() {
    // Arrange
    let declaration = build_seed_host_declaration(SeedHostDeclarationOverrides::default());
    let harness_handle: SeedHostContractHarnessHandle = Arc::new(ReferenceSeedHostHarness::new(
        declaration,
        HarnessFaultMode::None,
    ));
    let deps =
        build_seed_host_contract_runner_deps(harness_handle, SeedHostContractRunnerDepsOverrides);
    let regression_ciphertext =
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::IdempotentReplayAndResume),
            single_use_ticket_seed: Some(Some([0x33_u8; 32])),
            ..Default::default()
        });
    let regression_sidecar =
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::AcceptedFreshOutputConformance),
            object_role: Some(Some(SeedHostObjectRole::Sidecar)),
            object_bytes: Some(vec![0x7C_u8; 1_024]),
            ..Default::default()
        });
    let params = build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
        proptest_cases: Some(2_u32),
        ..Default::default()
    });
    let payload =
        build_seed_host_producer_contract_payload(SeedHostProducerContractPayloadOverrides {
            regression_cases: Some(vec![regression_ciphertext, regression_sidecar]),
        });
    let mock_fn: RunSeedHostProducerContractFn = mock_run_seed_host_producer_contract;

    // Act
    let deps_debug = format!("{deps:?}");
    let mut fut = run_seed_host_producer_contract(&deps, params.clone(), payload);
    let outcome = poll_ready(fut.as_mut()).expect("conformant producer contract must pass");
    let mut mock_fut = mock_fn(
        &deps,
        params,
        build_seed_host_producer_contract_payload(
            SeedHostProducerContractPayloadOverrides::default(),
        ),
    );
    let mock_outcome = poll_ready(mock_fut.as_mut());

    // Assert
    assert_eq!(
        deps_debug,
        "SeedHostContractRunnerDeps { member_id: \"owned\" }"
    );
    assert_eq!(outcome.member_id, SeedHostIdentifier::Owned);
    assert!(outcome.cases_verified >= 10);
    assert_eq!(
        mock_outcome,
        Ok(build_seed_host_producer_contract_success_return(
            SeedHostProducerContractSuccessReturnOverrides::default()
        ))
    );
} // producer_contract_runner_verifies_stateful_custody_lifecycles_and_idempotent_replays

/// Covers: SW-03@v4, BRANCH-CONSUMER-CONTRACT-PARAM-REFUSAL-OR-VIOLATION
/// Contract: run_seed_host_consumer_contract refuses empty entry_modes and proptest_cases == 0 before execution and classifies missing value refusals, wrong error dispositions, and dropped unconsumed single-use stage tickets into typed SeedHostContractError variants.
/// Arrange: a conformant ReferenceSeedHostHarness for parameter validation plus AcceptAllWithoutValidation, ReturnPreEffectFailureOnRefusal, and DropSingleUseTicketOnRefusal fault harnesses with a MalformedEncodingValueRefusal regression case carrying a 32-byte PresenceConfirmationNonce ticket seed.
/// Act: invoke run_seed_host_consumer_contract across all five failure configurations and poll each returned future.
/// Assert: EmptyEntryModes and ZeroProptestCases fail with 0 spawn_member calls, AcceptAllWithoutValidation returns ExpectedValueRefusalMissing, ReturnPreEffectFailureOnRefusal returns UnexpectedErrorDisposition, and DropSingleUseTicketOnRefusal returns SingleUseTicketNotRecovered, each matching its whole expected SeedHostContractError.
#[test]
fn consumer_contract_runner_refuses_invalid_params_missing_refusals_wrong_dispositions_and_dropped_tickets()
 {
    // Arrange
    let declaration = build_seed_host_declaration(SeedHostDeclarationOverrides {
        accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
        accepted_swarm_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        accepted_piece_geometry_forms: Some(BTreeSet::from([PieceGeometryForm::ALL[0]])),
        ..Default::default()
    });
    let base_harness = Arc::new(ReferenceSeedHostHarness::new(
        declaration.clone(),
        HarnessFaultMode::None,
    ));
    let base_handle: SeedHostContractHarnessHandle = base_harness.clone();
    let base_deps =
        build_seed_host_contract_runner_deps(base_handle, SeedHostContractRunnerDepsOverrides);
    let empty_modes_params =
        build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
            entry_modes: Some(BTreeSet::new()),
            ..Default::default()
        });
    let zero_cases_params =
        build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
            proptest_cases: Some(0_u32),
            ..Default::default()
        });
    let accept_all_handle: SeedHostContractHarnessHandle = Arc::new(ReferenceSeedHostHarness::new(
        declaration.clone(),
        HarnessFaultMode::AcceptAllWithoutValidation,
    ));
    let accept_all_deps = build_seed_host_contract_runner_deps(
        accept_all_handle,
        SeedHostContractRunnerDepsOverrides,
    );
    let wrong_disp_handle: SeedHostContractHarnessHandle = Arc::new(ReferenceSeedHostHarness::new(
        declaration.clone(),
        HarnessFaultMode::ReturnPreEffectFailureOnRefusal,
    ));
    let wrong_disp_deps = build_seed_host_contract_runner_deps(
        wrong_disp_handle,
        SeedHostContractRunnerDepsOverrides,
    );
    let drop_ticket_handle: SeedHostContractHarnessHandle = Arc::new(
        ReferenceSeedHostHarness::new(declaration, HarnessFaultMode::DropSingleUseTicketOnRefusal),
    );
    let drop_ticket_deps = build_seed_host_contract_runner_deps(
        drop_ticket_handle,
        SeedHostContractRunnerDepsOverrides,
    );
    let direct_mode_params =
        build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
            entry_modes: Some(BTreeSet::from([SeedHostContractEntryMode::DirectPort])),
            proptest_cases: Some(1_u32),
            ..Default::default()
        });
    let malformed_target_regression =
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::MalformedEncodingValueRefusal),
            malformed_slot: Some(Some(SeedHostInputSlot::TargetRoot)),
            single_use_ticket_seed: Some(Some([0x5E_u8; 32])),
            ..Default::default()
        });
    let regression_payload =
        build_seed_host_consumer_contract_payload(SeedHostConsumerContractPayloadOverrides {
            regression_cases: Some(vec![malformed_target_regression]),
        });
    let expected_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };

    // Act
    let mut f_empty = run_seed_host_consumer_contract(
        &base_deps,
        empty_modes_params,
        build_seed_host_consumer_contract_payload(
            SeedHostConsumerContractPayloadOverrides::default(),
        ),
    );
    let empty_res = poll_ready(f_empty.as_mut());
    let mut f_zero = run_seed_host_consumer_contract(
        &base_deps,
        zero_cases_params,
        build_seed_host_consumer_contract_payload(
            SeedHostConsumerContractPayloadOverrides::default(),
        ),
    );
    let zero_res = poll_ready(f_zero.as_mut());
    let mut f_accept = run_seed_host_consumer_contract(
        &accept_all_deps,
        direct_mode_params.clone(),
        regression_payload.clone(),
    );
    let accept_res = poll_ready(f_accept.as_mut());
    let mut f_disp = run_seed_host_consumer_contract(
        &wrong_disp_deps,
        direct_mode_params.clone(),
        regression_payload.clone(),
    );
    let disp_res = poll_ready(f_disp.as_mut());
    let mut f_drop =
        run_seed_host_consumer_contract(&drop_ticket_deps, direct_mode_params, regression_payload);
    let drop_res = poll_ready(f_drop.as_mut());

    // Assert
    assert_eq!(base_harness.spawn_count(), 0);
    assert_eq!(empty_res, Err(SeedHostContractError::EmptyEntryModes));
    assert_eq!(zero_res, Err(SeedHostContractError::ZeroProptestCases));
    assert_eq!(
        accept_res,
        Err(SeedHostContractError::ExpectedValueRefusalMissing {
            entry_mode: SeedHostContractEntryMode::DirectPort,
            check_kind: SeedHostContractCheckKind::MalformedEncodingValueRefusal,
            operation: SeedHostOperationKind::PinCustody,
            detail: String::from("member accepted input requiring ValueRefusal"),
        })
    );
    assert_eq!(
        disp_res,
        Err(SeedHostContractError::UnexpectedErrorDisposition {
            entry_mode: SeedHostContractEntryMode::DirectPort,
            check_kind: SeedHostContractCheckKind::MalformedEncodingValueRefusal,
            operation: SeedHostOperationKind::PinCustody,
            expected_disposition: SeedHostDisposition::ValueRefusal,
            actual_disposition: SeedHostDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        drop_res,
        Err(SeedHostContractError::SingleUseTicketNotRecovered {
            entry_mode: SeedHostContractEntryMode::DirectPort,
            check_kind: SeedHostContractCheckKind::MalformedEncodingValueRefusal,
            operation: SeedHostOperationKind::PinCustody,
            expected_ticket_form,
            recovered_ticket_form: None,
        })
    );
} // consumer_contract_runner_refuses_invalid_params_missing_refusals_wrong_dispositions_and_dropped_tickets

/// Covers: SW-03@v4, BRANCH-CONSUMER-CONTRACT-ACCEPTANCE-BOUNDS-AND-MALFORMED-REFUSALS-VERIFIED@v2
/// Contract: run_seed_host_consumer_contract replays persisted regression cases ahead of seeded proptest suites across FamilyCall (including UnselectedIdentifier refusal) and DirectPort, verifying accepted relational combinations, unaccepted descriptor/scope refusals, exact declared quota/locator/slice/challenge-leaf bound edges, and shrinking malformed product encoding ValueRefusal with constant-time single-use ticket move recovery.
/// Arrange: a conformant ReferenceSeedHostHarness, persisted regression cases covering UnselectedMemberTicketRecovery, UnacceptedDescriptorOrScopeRefused, DeclaredBoundEdgeEnforcement, and MalformedEncodingValueRefusal (both port-decoded TargetRoot and pre-invocation Outboard), and SeedHostContractRunnerParams enabling FamilyCall and DirectPort with 2 seeded proptest cases.
/// Act: invoke run_seed_host_consumer_contract and invoke mock_run_seed_host_consumer_contract through RunSeedHostConsumerContractFn.
/// Assert: run_seed_host_consumer_contract resolves to Ok with member_id Owned and cases_verified >= 20, and mock_run_seed_host_consumer_contract resolves to its default success return.
#[test]
fn consumer_contract_runner_verifies_accepted_forms_bound_edges_and_malformed_encoding_ticket_recovery()
 {
    // Arrange
    let declaration = build_seed_host_declaration(SeedHostDeclarationOverrides {
        accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
        accepted_swarm_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        accepted_piece_geometry_forms: Some(BTreeSet::from([PieceGeometryForm::ALL[0]])),
        ..Default::default()
    });
    let harness_handle: SeedHostContractHarnessHandle = Arc::new(ReferenceSeedHostHarness::new(
        declaration,
        HarnessFaultMode::None,
    ));
    let deps =
        build_seed_host_contract_runner_deps(harness_handle, SeedHostContractRunnerDepsOverrides);
    let regressions = vec![
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::UnselectedMemberTicketRecovery),
            single_use_ticket_seed: Some(Some([0x11_u8; 32])),
            ..Default::default()
        }),
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused),
            single_use_ticket_seed: Some(Some([0x22_u8; 32])),
            ..Default::default()
        }),
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement),
            single_use_ticket_seed: Some(Some([0x33_u8; 32])),
            ..Default::default()
        }),
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::MalformedEncodingValueRefusal),
            malformed_slot: Some(Some(SeedHostInputSlot::TargetRoot)),
            single_use_ticket_seed: Some(Some([0x44_u8; 32])),
            ..Default::default()
        }),
        build_seed_host_contract_regression_case(SeedHostContractRegressionCaseOverrides {
            check_kind: Some(SeedHostContractCheckKind::MalformedEncodingValueRefusal),
            malformed_slot: Some(Some(SeedHostInputSlot::Outboard)),
            single_use_ticket_seed: Some(Some([0x55_u8; 32])),
            ..Default::default()
        }),
    ];
    let params = build_seed_host_contract_runner_params(SeedHostContractRunnerParamsOverrides {
        proptest_cases: Some(2_u32),
        ..Default::default()
    });
    let payload =
        build_seed_host_consumer_contract_payload(SeedHostConsumerContractPayloadOverrides {
            regression_cases: Some(regressions),
        });
    let mock_fn: RunSeedHostConsumerContractFn = mock_run_seed_host_consumer_contract;

    // Act
    let mut fut = run_seed_host_consumer_contract(&deps, params.clone(), payload);
    let outcome = poll_ready(fut.as_mut()).expect("conformant consumer contract must pass");
    let mut mock_fut = mock_fn(
        &deps,
        params,
        build_seed_host_consumer_contract_payload(
            SeedHostConsumerContractPayloadOverrides::default(),
        ),
    );
    let mock_outcome = poll_ready(mock_fut.as_mut());

    // Assert
    assert_eq!(outcome.member_id, SeedHostIdentifier::Owned);
    assert!(outcome.cases_verified >= 20);
    assert_eq!(
        mock_outcome,
        Ok(build_seed_host_consumer_contract_success_return(
            SeedHostConsumerContractSuccessReturnOverrides::default()
        ))
    );
} // consumer_contract_runner_verifies_accepted_forms_bound_edges_and_malformed_encoding_ticket_recovery
