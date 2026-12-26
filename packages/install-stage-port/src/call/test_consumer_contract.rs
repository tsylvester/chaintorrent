//! Unit tests covering every branch of [`super::run_install_stage_consumer_contract`] across empty accepted/refusal lists, accepted invocation failure, unexpected refusal success, unexpected refusal disposition, refusal detail divergence, unconsumed-inputs constant-time recovery divergence, and full canonical consumer matrix pass.

use crate::declaration::{
    InstallOperationKind, InstallStageInputSlot, build_install_stage_member_declaration,
};
use crate::error::{InstallStageDisposition, InstallStageRefusalDetail};
use crate::port::{InstallStageInvocationEnvelope, build_install_stage_output};

use super::interface::{InstallStageContractReport, InstallStageContractViolation};
use super::mock::{
    InstallStageCallDepsOverrides, InstallStageConsumerContractPayloadOverrides,
    InstallStageConsumerRefusalCaseOverrides, build_install_stage_call_deps,
    build_install_stage_consumer_accepted_case, build_install_stage_consumer_contract_params,
    build_install_stage_consumer_contract_payload, build_install_stage_consumer_refusal_case,
};
use super::run_install_stage_consumer_contract;
use super::test_support::{
    ReferenceInstallStagePort, ScriptedPort, block_on_future, build_conforming_output_for_fresh,
    pre_effect_member_error, unconsumed_with_fill,
};

/// Covers: IC-05@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-ACCEPTED-CASES
/// Contract: run_install_stage_consumer_contract refuses empty accepted_cases fail-closed with EmptyAcceptedCases.
/// Arrange: valid call deps and a consumer payload with empty accepted_cases and non-empty refusal_cases.
/// Act: invoke run_install_stage_consumer_contract.
/// Assert: returns Err(EmptyAcceptedCases) with zero port invocations.
#[test]
fn consumer_contract_refuses_empty_accepted_cases() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let payload = build_install_stage_consumer_contract_payload(
        InstallStageConsumerContractPayloadOverrides {
            accepted_cases: Some(Vec::new()),
            refusal_cases: None,
        },
    );

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::EmptyAcceptedCases)
    );
    assert_eq!(port.invocation_count(), 0_usize);
} // consumer_contract_refuses_empty_accepted_cases

/// Covers: IC-05@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-REFUSAL-CASES
/// Contract: run_install_stage_consumer_contract refuses empty refusal_cases fail-closed with EmptyRefusalCases.
/// Arrange: valid call deps and a consumer payload with non-empty accepted_cases and empty refusal_cases.
/// Act: invoke run_install_stage_consumer_contract.
/// Assert: returns Err(EmptyRefusalCases) with zero port invocations.
#[test]
fn consumer_contract_refuses_empty_refusal_cases() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let payload = build_install_stage_consumer_contract_payload(
        InstallStageConsumerContractPayloadOverrides {
            accepted_cases: None,
            refusal_cases: Some(Vec::new()),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::EmptyRefusalCases)
    );
    assert_eq!(port.invocation_count(), 0_usize);
} // consumer_contract_refuses_empty_refusal_cases

/// Covers: SI-01@v3, IC-05@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-FAILED
/// Contract: run_install_stage_consumer_contract fails closed with AcceptedInvocationFailed when an accepted case fails in call_install_stage.
/// Arrange: ScriptedPort returning PreEffectFailure on every call alongside valid consumer contract payload.
/// Act: invoke run_install_stage_consumer_contract.
/// Assert: returns Err(AcceptedInvocationFailed { case_index: 0, operation: CleanInstall, disposition: PreEffectFailure, refusal_detail: None }).
#[test]
fn consumer_contract_reports_accepted_case_failure() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ScriptedPort {
        handler: |params, payload| {
            Err(pre_effect_member_error(
                601_u32,
                params.plan_params.operation(),
                payload,
            ))
        },
    };
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let payload = build_install_stage_consumer_contract_payload(
        InstallStageConsumerContractPayloadOverrides {
            accepted_cases: Some(vec![build_install_stage_consumer_accepted_case(
                Default::default(),
            )]),
            refusal_cases: Some(vec![build_install_stage_consumer_refusal_case(
                Default::default(),
            )]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::AcceptedInvocationFailed {
            case_index: 0_usize,
            operation: InstallOperationKind::CleanInstall,
            disposition: InstallStageDisposition::PreEffectFailure,
            refusal_detail: None,
        })
    );
} // consumer_contract_reports_accepted_case_failure

/// Covers: IC-05@v3, BRANCH-CONSUMER-CONTRACT-REFUSAL-UNEXPECTED-SUCCESS
/// Contract: run_install_stage_consumer_contract fails closed with RefusalCaseSucceeded when a refusal case returns Ok(output).
/// Arrange: ScriptedPort that blindly succeeds on out-of-bound runtime payloads (case_index 3 in the canonical refusal list).
/// Act: invoke run_install_stage_consumer_contract over the canonical payload.
/// Assert: returns Err(RefusalCaseSucceeded { case_index: 3, operation: CleanInstall }).
#[test]
fn consumer_contract_detects_refusal_case_that_unexpectedly_succeeds() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let permissive_port = ScriptedPort {
        handler: |params, payload| match &payload.envelope {
            InstallStageInvocationEnvelope::Fresh(input) => Ok(build_conforming_output_for_fresh(
                params,
                input,
                boundary_wrappers::idempotency_primitives::FencingToken::initial(),
            )),
            InstallStageInvocationEnvelope::ResumeByKey => {
                Ok(build_install_stage_output(Default::default()))
            }
        },
    };
    let deps = build_install_stage_call_deps(
        &declaration,
        &permissive_port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let payload = build_install_stage_consumer_contract_payload(Default::default());

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::RefusalCaseSucceeded {
            case_index: 3_usize,
            operation: InstallOperationKind::CleanInstall,
        })
    );
} // consumer_contract_detects_refusal_case_that_unexpectedly_succeeds

/// Covers: SI-04@v3, IC-02@v3, IC-05@v3, BRANCH-CONSUMER-CONTRACT-UNEXPECTED-DISPOSITION
/// Contract: run_install_stage_consumer_contract fails closed with UnexpectedRefusalDisposition when a refusal case returns an error disposition other than ValueRefusal.
/// Arrange: ScriptedPort that succeeds on valid runtime inputs but fails with PreEffectFailure instead of ValueRefusal on out-of-bound release_sequence == 0.
/// Act: invoke run_install_stage_consumer_contract over the canonical payload.
/// Assert: returns Err(UnexpectedRefusalDisposition { case_index: 3, actual_disposition: PreEffectFailure }).
#[test]
fn consumer_contract_detects_non_value_refusal_disposition() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let wrong_disposition_port = ScriptedPort {
        handler: |params, payload| {
            let is_bad_artifact = match &payload.envelope {
                InstallStageInvocationEnvelope::Fresh(input) => input
                    .artifact_bundle
                    .as_ref()
                    .is_some_and(|artifact| artifact.release_sequence == 0_u64),
                InstallStageInvocationEnvelope::ResumeByKey => false,
            };
            if is_bad_artifact {
                Err(pre_effect_member_error(
                    602_u32,
                    params.plan_params.operation(),
                    payload,
                ))
            } else {
                Ok(build_install_stage_output(Default::default()))
            }
        },
    };
    let deps = build_install_stage_call_deps(
        &declaration,
        &wrong_disposition_port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let payload = build_install_stage_consumer_contract_payload(Default::default());

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            InstallStageContractViolation::UnexpectedRefusalDisposition {
                case_index: 3_usize,
                actual_disposition: InstallStageDisposition::PreEffectFailure,
            }
        )
    );
} // consumer_contract_detects_non_value_refusal_disposition

/// Covers: IC-05@v3, BRANCH-CONSUMER-CONTRACT-REFUSAL-DETAIL-DIVERGENCE
/// Contract: run_install_stage_consumer_contract reports RefusalDetailDivergence when observed refusal_detail disagrees with expected_refusal_detail.
/// Arrange: a refusal case that actually fails on ArtifactBundle but asserts expected_refusal_detail on StoreRootLayout.
/// Act: invoke run_install_stage_consumer_contract.
/// Assert: returns Err(RefusalDetailDivergence) carrying both expected (StoreRootLayout) and actual (ArtifactBundle) refusal details.
#[test]
fn consumer_contract_detects_refusal_detail_divergence() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let expected_detail = Some(InstallStageRefusalDetail::ReceiptFormRefusal {
        expected_slot: InstallStageInputSlot::StoreRootLayout,
    });
    let mismatched_refusal =
        build_install_stage_consumer_refusal_case(InstallStageConsumerRefusalCaseOverrides {
            expected_refusal_detail: Some(expected_detail.clone()),
            ..Default::default()
        });
    let payload = build_install_stage_consumer_contract_payload(
        InstallStageConsumerContractPayloadOverrides {
            accepted_cases: Some(vec![build_install_stage_consumer_accepted_case(
                Default::default(),
            )]),
            refusal_cases: Some(vec![mismatched_refusal]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::RefusalDetailDivergence {
            case_index: 0_usize,
            expected_detail,
            actual_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: InstallStageInputSlot::ArtifactBundle,
            }),
        })
    );
} // consumer_contract_detects_refusal_detail_divergence

/// Covers: SI-11@v3, IC-04@v3, BRANCH-CONSUMER-CONTRACT-UNCONSUMED-INPUTS-DIVERGENCE
/// Contract: run_install_stage_consumer_contract detects constant-time secret-byte divergence in recovered UnconsumedInstallStageInputs even when SingleUseFormDescriptor maps match, reporting only secret-free form descriptors.
/// Arrange: a refusal case expecting 64-byte 0xFE secret bytes while the payload carries default 64-byte secret bytes (same SingleUseFormDescriptor, distinct bytes).
/// Act: invoke run_install_stage_consumer_contract.
/// Assert: returns Err(UnconsumedInputsRecoveryDivergence { case_index: 0, .. }) carrying only form-descriptor maps.
#[test]
fn consumer_contract_detects_secret_byte_divergence_in_recovered_inputs() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let expected_different_bytes = unconsumed_with_fill(64_usize, 0xFE_u8);
    let expected_forms = expected_different_bytes.form_descriptors();
    let refusal_case =
        build_install_stage_consumer_refusal_case(InstallStageConsumerRefusalCaseOverrides {
            expected_unconsumed_inputs: Some(expected_different_bytes),
            ..Default::default()
        });
    let payload = build_install_stage_consumer_contract_payload(
        InstallStageConsumerContractPayloadOverrides {
            accepted_cases: Some(vec![build_install_stage_consumer_accepted_case(
                Default::default(),
            )]),
            refusal_cases: Some(vec![refusal_case]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(
            InstallStageContractViolation::UnconsumedInputsRecoveryDivergence {
                case_index: 0_usize,
                expected_forms: expected_forms.clone(),
                actual_forms: expected_forms,
            }
        )
    );
} // consumer_contract_detects_secret_byte_divergence_in_recovered_inputs

/// Covers: SI-01@v3, SI-02@v3, SI-04@v3, SI-11@v3, SI-19@v3, SI-20@v3, IC-01@v3, IC-02@v3, IC-04@v3, IC-05@v3, IC-08@v3, BRANCH-CONSUMER-CONTRACT-PASSED
/// Contract: run_install_stage_consumer_contract verifies all at-bound accepted cases and all refusal cases (unaccepted descriptor, wrapper-form mismatch, CacheOnly secret refusal, and out-of-bound runtime payload with opaque member error source and constant-time single-use recovery).
/// Arrange: ReferenceInstallStagePort and default build_install_stage_consumer_contract_payload (2 accepted at-bound cases, 4 refusal cases).
/// Act: invoke run_install_stage_consumer_contract.
/// Assert: returns Ok(InstallStageContractReport { accepted_cases_verified: 2, refusal_cases_verified: 4 }) and invokes the port only for accepted cases plus the runtime out-of-bound refusal case (3 times total).
#[test]
fn consumer_contract_passes_full_canonical_matrix() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_consumer_contract_params(Default::default());
    let payload = build_install_stage_consumer_contract_payload(Default::default());
    let expected_accepted = payload.accepted_cases.len();
    let expected_refusals = payload.refusal_cases.len();

    // Act
    let result = block_on_future(run_install_stage_consumer_contract(&deps, params, payload));

    // Assert
    assert_eq!(expected_accepted, 2_usize);
    assert_eq!(expected_refusals, 4_usize);
    assert_eq!(
        result,
        Ok(InstallStageContractReport {
            accepted_cases_verified: expected_accepted,
            refusal_cases_verified: expected_refusals,
        })
    );
    // 2 accepted cases + 1 runtime out-of-bound refusal case reach port.invoke; 3 pre-dispatch refusals stop ahead of port.invoke.
    assert_eq!(port.invocation_count(), 3_usize);
} // consumer_contract_passes_full_canonical_matrix
