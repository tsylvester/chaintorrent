//! Unit tests proving [`super::run_sidecar_stage_consumer_contract`] precondition checks, violation detection across all consumer invariants, and full 7-category verification.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use crate::declaration::SidecarStageIdentifier;

use super::interface_contract::{
    SidecarConsumerContractCheck, SidecarConsumerRefusalCategory, SidecarStageConsumerContractDeps,
    SidecarStageConsumerContractError, SidecarStageConsumerContractParams,
    SidecarStageConsumerContractPayload,
};
use super::mock::{
    SidecarStageCallDepsOverrides, SidecarStageConsumerContractDepsOverrides,
    SidecarStageConsumerContractParamsOverrides, build_sidecar_stage_call_deps,
    build_sidecar_stage_consumer_contract_deps, build_sidecar_stage_consumer_contract_params,
    build_sidecar_stage_consumer_contract_payload,
};
use super::run_sidecar_stage_consumer_contract;
use super::test_harness::{FaultMode, default_registered_deps, poll_ready};

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-GENERATION-REFUSAL
/// Contract: run_sidecar_stage_consumer_contract refuses unregistered target_member and cases_per_category == 0 ahead of dispatch.
/// Arrange: empty call_deps and a conformant member with cases_per_category == 0.
/// Act: invoke run_sidecar_stage_consumer_contract for both precondition failures.
/// Assert: returns exact TargetMemberNotRegistered and ZeroCasesPerCategory errors.
#[test]
fn consumer_contract_refuses_unregistered_member_and_zero_cases() {
    // Arrange
    let empty_deps =
        build_sidecar_stage_consumer_contract_deps(SidecarStageConsumerContractDepsOverrides {
            call_deps: Some(build_sidecar_stage_call_deps(
                SidecarStageCallDepsOverrides { members: None },
            )),
        });
    let conformant_deps = SidecarStageConsumerContractDeps {
        call_deps: default_registered_deps(FaultMode::Conformant),
    };
    let default_params = build_sidecar_stage_consumer_contract_params(Default::default());
    let zero_params =
        build_sidecar_stage_consumer_contract_params(SidecarStageConsumerContractParamsOverrides {
            cases_per_category: Some(0),
            ..Default::default()
        });

    // Act
    let missing_err = poll_ready(run_sidecar_stage_consumer_contract(
        &empty_deps,
        default_params,
        build_sidecar_stage_consumer_contract_payload(Default::default()),
    ))
    .expect_err("unregistered target must fail");
    let zero_err = poll_ready(run_sidecar_stage_consumer_contract(
        &conformant_deps,
        zero_params,
        build_sidecar_stage_consumer_contract_payload(Default::default()),
    ))
    .expect_err("zero cases_per_category must fail");

    // Assert
    assert_eq!(
        missing_err,
        SidecarStageConsumerContractError::TargetMemberNotRegistered {
            target_member: SidecarStageIdentifier::SidecarStage,
        }
    );
    assert_eq!(
        zero_err,
        SidecarStageConsumerContractError::ZeroCasesPerCategory
    );
} // consumer_contract_refuses_unregistered_member_and_zero_cases

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CONSUMER-CONTRACT-VIOLATION-DETECTED
/// Contract: run_sidecar_stage_consumer_contract detects accepted/boundary case refusal, negative-case success, wrong failure disposition, wrong pre-decapsulation validation phase order, and dropped single-use recovery.
/// Arrange: five fault-injected members (RefuseValidWrapCall, AcceptNegativeValidate, ReturnPreEffectFailureInsteadOfValueRefusal, ReturnWrongValidationPhase, DropSingleUseOnRefusal).
/// Act: invoke run_sidecar_stage_consumer_contract against each fault-injected member.
/// Assert: returns AcceptedOrBoundaryCaseRefused, NegativeCaseSucceeded, UnexpectedFailureDisposition, ValidationPhaseOrderMismatch, and SingleUseRecoveryMismatch respectively.
#[test]
fn consumer_contract_detects_all_five_violation_classes() {
    // Arrange
    let params = SidecarStageConsumerContractParams {
        target_member: SidecarStageIdentifier::SidecarStage,
        cases_per_category: 1,
        deterministic_seed: [0x3C_u8; 32],
    };
    let empty_payload = || SidecarStageConsumerContractPayload {
        explicit_valid_cases: Vec::new(),
        explicit_negative_cases: Vec::new(),
    };

    // Act
    let err_refused_valid = poll_ready(run_sidecar_stage_consumer_contract(
        &SidecarStageConsumerContractDeps {
            call_deps: default_registered_deps(FaultMode::RefuseValidWrapCall),
        },
        params,
        empty_payload(),
    ))
    .expect_err("refusing valid wrap case must fail");

    let err_neg_succeeded = poll_ready(run_sidecar_stage_consumer_contract(
        &SidecarStageConsumerContractDeps {
            call_deps: default_registered_deps(FaultMode::AcceptNegativeValidate),
        },
        params,
        empty_payload(),
    ))
    .expect_err("accepting negative validate case must fail");

    let err_wrong_disp = poll_ready(run_sidecar_stage_consumer_contract(
        &SidecarStageConsumerContractDeps {
            call_deps: default_registered_deps(
                FaultMode::ReturnPreEffectFailureInsteadOfValueRefusal,
            ),
        },
        params,
        empty_payload(),
    ))
    .expect_err("returning PreEffectFailure instead of ValueRefusal must fail");

    let err_wrong_phase = poll_ready(run_sidecar_stage_consumer_contract(
        &SidecarStageConsumerContractDeps {
            call_deps: default_registered_deps(FaultMode::ReturnWrongValidationPhase),
        },
        params,
        empty_payload(),
    ))
    .expect_err("returning wrong SidecarValidationPhase must fail");

    let err_dropped_su = poll_ready(run_sidecar_stage_consumer_contract(
        &SidecarStageConsumerContractDeps {
            call_deps: default_registered_deps(FaultMode::DropSingleUseOnRefusal),
        },
        params,
        empty_payload(),
    ))
    .expect_err("dropping single-use wrappers on refusal must fail");

    // Assert
    assert!(matches!(
        err_refused_valid,
        SidecarStageConsumerContractError::AcceptedOrBoundaryCaseRefused { .. }
    ));
    assert!(matches!(
        err_neg_succeeded,
        SidecarStageConsumerContractError::NegativeCaseSucceeded { .. }
    ));
    assert!(matches!(
        err_wrong_disp,
        SidecarStageConsumerContractError::UnexpectedFailureDisposition { .. }
    ));
    assert!(matches!(
        err_wrong_phase,
        SidecarStageConsumerContractError::ValidationPhaseOrderMismatch { .. }
    ));
    assert!(matches!(
        err_dropped_su,
        SidecarStageConsumerContractError::SingleUseRecoveryMismatch { .. }
    ));
} // consumer_contract_detects_all_five_violation_classes

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CONSUMER-CONTRACT-ALL-CATEGORIES-VERIFIED
/// Contract: run_sidecar_stage_consumer_contract verifies all 7 SidecarConsumerContractCheck checks and all 7 SidecarConsumerRefusalCategory categories including exact-declared bounds, persisted regressions, phase order, malformed encodings, and single-use recovery on a conformant member.
/// Arrange: conformant registered member with cases_per_category = 1.
/// Act: invoke run_sidecar_stage_consumer_contract.
/// Assert: returns Ok(report) covering all 7 verified_checks, all 7 verified_categories, and positive executed_case_count.
#[test]
fn consumer_contract_verifies_all_checks_and_categories_on_conformant_member() {
    // Arrange
    let deps = SidecarStageConsumerContractDeps {
        call_deps: default_registered_deps(FaultMode::Conformant),
    };
    let params = SidecarStageConsumerContractParams {
        target_member: SidecarStageIdentifier::SidecarStage,
        cases_per_category: 1,
        deterministic_seed: [0x6D_u8; 32],
    };
    let payload = SidecarStageConsumerContractPayload {
        explicit_valid_cases: Vec::new(),
        explicit_negative_cases: Vec::new(),
    };

    // Act
    let report = poll_ready(run_sidecar_stage_consumer_contract(&deps, params, payload))
        .expect("conformant member must pass consumer contract");

    // Assert
    assert_eq!(report.target_member, SidecarStageIdentifier::SidecarStage);
    assert_eq!(
        report.verified_checks,
        BTreeSet::from(SidecarConsumerContractCheck::ALL)
    );
    assert_eq!(
        report.verified_categories,
        BTreeSet::from(SidecarConsumerRefusalCategory::ALL)
    );
    assert!(report.executed_case_count >= 14);
} // consumer_contract_verifies_all_checks_and_categories_on_conformant_member
