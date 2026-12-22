//! Unit tests covering every branch of [`super::ClaimStagePlanParameters::try_new`] and its `const fn` readers.

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    ClaimStageCrashRepetitionPolicy, ClaimStageDeclarationError, ClaimStageFinalityMode,
    ClaimStageOperation, ClaimStagePlanParameters, FirstFinderDependencyPolicy,
    IssuanceHandoverPolicy, MAX_CLAIM_SET_RECORD_COUNT, MAX_LIVE_PARAMETER_SETS_PER_ASSET,
    MAX_VOUCHER_VALIDITY_WINDOW_SECONDS, MIN_CLAIM_SET_RECORD_COUNT,
    MIN_LIVE_PARAMETER_SETS_AT_CLAIM, MIN_VOUCHER_VALIDITY_WINDOW_SECONDS,
    ParameterSetLifecycleAction, SidecarMutationPolicy, VerifierKeyStatusPolicy,
};
use super::mock::{
    ClaimStagePlanParametersConstructorParamsOverrides, ClaimStagePlanParametersOverrides,
    build_claim_stage_plan_parameters, build_claim_stage_plan_parameters_constructor_params,
};

/// Covers: PC-03, PC-05, PC-06, PC-07, CD-06, LC-09, BRANCH-PLAN-PARAMS-CLAIM-SET-BOUNDS-REFUSED, BRANCH-PLAN-PARAMS-LIVE-SET-BOUNDS-REFUSED, BRANCH-PLAN-PARAMS-VOUCHER-WINDOW-REFUSED, BRANCH-PLAN-PARAMS-HANDOVER-DISALLOWED, BRANCH-PLAN-PARAMS-SIDECAR-POLICY-MISMATCH, BRANCH-PLAN-PARAMS-LIFECYCLE-ACTION-MISMATCH, BRANCH-PLAN-PARAMS-FINALIZER-RETRY-NON-COMPENSABLE, BRANCH-PLAN-PARAMS-EXECUTION-SCOPE-MISMATCH
/// Contract: ClaimStagePlanParameters::try_new refuses out-of-bounds claim-set record counts, per-operation live parameter-set counts, and voucher validity windows, as well as encrypted handover outside ClaimEscrow, mismatched SidecarMutationPolicy or ParameterSetLifecycleAction pairs, IdempotentFinalizerRetry under non-Compensable finality, and mismatched crash-policy/execution-scope pairs.
/// Arrange: twenty-three named refusal cases built directly via build_claim_stage_plan_parameters_constructor_params covering all eight refusal branches.
/// Act: invoke ClaimStagePlanParameters::try_new once per case row.
/// Assert: every case returns its exact ClaimStageDeclarationError refusal variant.
#[test]
fn plan_parameters_refuse_out_of_bounds_and_disallowed_policy_combinations() {
    // Arrange
    let over_max_records = MAX_CLAIM_SET_RECORD_COUNT
        .checked_add(1)
        .expect("max claim set records + 1 fits u32");
    let over_max_live_sets = MAX_LIVE_PARAMETER_SETS_PER_ASSET
        .checked_add(1)
        .expect("max live sets + 1 fits u16");
    let over_max_window = MAX_VOUCHER_VALIDITY_WINDOW_SECONDS
        .checked_add(1)
        .expect("max voucher window + 1 fits u64");
    let cases = [
        (
            "claim_set_records_zero",
            "BRANCH-PLAN-PARAMS-CLAIM-SET-BOUNDS-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    max_claim_set_records: Some(0),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::ClaimSetRecordCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_CLAIM_SET_RECORD_COUNT,
                max_count: MAX_CLAIM_SET_RECORD_COUNT,
            },
        ),
        (
            "claim_set_records_over_max",
            "BRANCH-PLAN-PARAMS-CLAIM-SET-BOUNDS-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    max_claim_set_records: Some(over_max_records),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::ClaimSetRecordCountOutOfBounds {
                actual_count: over_max_records,
                min_count: MIN_CLAIM_SET_RECORD_COUNT,
                max_count: MAX_CLAIM_SET_RECORD_COUNT,
            },
        ),
        (
            "claim_escrow_live_sets_below_two",
            "BRANCH-PLAN-PARAMS-LIVE-SET-BOUNDS-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds {
                operation: ClaimStageOperation::ClaimEscrow,
                actual_count: 1,
                min_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
                max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
            },
        ),
        (
            "publish_successor_live_sets_below_two",
            "BRANCH-PLAN-PARAMS-LIVE-SET-BOUNDS-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::PublishSuccessor),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds {
                operation: ClaimStageOperation::PublishSuccessor,
                actual_count: 1,
                min_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
                max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
            },
        ),
        (
            "add_sidecar_live_sets_zero",
            "BRANCH-PLAN-PARAMS-LIVE-SET-BOUNDS-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::AddSidecar),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(0),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds {
                operation: ClaimStageOperation::AddSidecar,
                actual_count: 0,
                min_count: 1,
                max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
            },
        ),
        (
            "replace_credential_live_sets_zero",
            "BRANCH-PLAN-PARAMS-LIVE-SET-BOUNDS-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::ReplaceCredential),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(0),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds {
                operation: ClaimStageOperation::ReplaceCredential,
                actual_count: 0,
                min_count: 1,
                max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
            },
        ),
        (
            "retire_parameter_set_live_sets_over_max",
            "BRANCH-PLAN-PARAMS-LIVE-SET-BOUNDS-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::RetireParameterSet),
                    parameter_set_lifecycle_action: Some(
                        ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                    ),
                    live_parameter_set_count: Some(over_max_live_sets),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds {
                operation: ClaimStageOperation::RetireParameterSet,
                actual_count: over_max_live_sets,
                min_count: 1,
                max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
            },
        ),
        (
            "voucher_window_zero",
            "BRANCH-PLAN-PARAMS-VOUCHER-WINDOW-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    max_voucher_validity_window_seconds: Some(0),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::VoucherValidityWindowOutOfBounds {
                actual_seconds: 0,
                min_seconds: MIN_VOUCHER_VALIDITY_WINDOW_SECONDS,
                max_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
            },
        ),
        (
            "voucher_window_over_max",
            "BRANCH-PLAN-PARAMS-VOUCHER-WINDOW-REFUSED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    max_voucher_validity_window_seconds: Some(over_max_window),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::VoucherValidityWindowOutOfBounds {
                actual_seconds: over_max_window,
                min_seconds: MIN_VOUCHER_VALIDITY_WINDOW_SECONDS,
                max_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
            },
        ),
        (
            "handover_disallowed_add_sidecar",
            "BRANCH-PLAN-PARAMS-HANDOVER-DISALLOWED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::AddSidecar),
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::HandoverNotAdmittedForOperation {
                operation: ClaimStageOperation::AddSidecar,
                handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            },
        ),
        (
            "handover_disallowed_publish_successor",
            "BRANCH-PLAN-PARAMS-HANDOVER-DISALLOWED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::PublishSuccessor),
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::HandoverNotAdmittedForOperation {
                operation: ClaimStageOperation::PublishSuccessor,
                handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            },
        ),
        (
            "handover_disallowed_replace_credential",
            "BRANCH-PLAN-PARAMS-HANDOVER-DISALLOWED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::ReplaceCredential),
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::HandoverNotAdmittedForOperation {
                operation: ClaimStageOperation::ReplaceCredential,
                handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            },
        ),
        (
            "handover_disallowed_retire_parameter_set",
            "BRANCH-PLAN-PARAMS-HANDOVER-DISALLOWED",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::RetireParameterSet),
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    parameter_set_lifecycle_action: Some(
                        ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                    ),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::HandoverNotAdmittedForOperation {
                operation: ClaimStageOperation::RetireParameterSet,
                handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            },
        ),
        (
            "sidecar_policy_mismatch_add_sidecar",
            "BRANCH-PLAN-PARAMS-SIDECAR-POLICY-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::AddSidecar),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::SidecarMutationPolicyMismatch {
                operation: ClaimStageOperation::AddSidecar,
                actual_policy: SidecarMutationPolicy::Unchanged,
            },
        ),
        (
            "sidecar_policy_mismatch_publish_successor",
            "BRANCH-PLAN-PARAMS-SIDECAR-POLICY-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::PublishSuccessor),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::SidecarMutationPolicyMismatch {
                operation: ClaimStageOperation::PublishSuccessor,
                actual_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
        ),
        (
            "sidecar_policy_mismatch_claim_escrow",
            "BRANCH-PLAN-PARAMS-SIDECAR-POLICY-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::SidecarMutationPolicyMismatch {
                operation: ClaimStageOperation::ClaimEscrow,
                actual_policy: SidecarMutationPolicy::FullLiveSetCoverage,
            },
        ),
        (
            "lifecycle_action_mismatch_retire_parameter_set",
            "BRANCH-PLAN-PARAMS-LIFECYCLE-ACTION-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    operation: Some(ClaimStageOperation::RetireParameterSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::ParameterSetLifecycleActionMismatch {
                operation: ClaimStageOperation::RetireParameterSet,
                actual_action: ParameterSetLifecycleAction::PreserveLive,
            },
        ),
        (
            "finalizer_retry_under_resumable",
            "BRANCH-PLAN-PARAMS-FINALIZER-RETRY-NON-COMPENSABLE",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    finality_mode: Some(ClaimStageFinalityMode::Resumable),
                    crash_repetition_policy: Some(
                        ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                    ),
                    execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::FinalizerRetryRequiresCompensableFinality {
                finality_mode: ClaimStageFinalityMode::Resumable,
            },
        ),
        (
            "finalizer_retry_under_terminal",
            "BRANCH-PLAN-PARAMS-FINALIZER-RETRY-NON-COMPENSABLE",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    finality_mode: Some(ClaimStageFinalityMode::Terminal),
                    crash_repetition_policy: Some(
                        ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                    ),
                    execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::FinalizerRetryRequiresCompensableFinality {
                finality_mode: ClaimStageFinalityMode::Terminal,
            },
        ),
        (
            "custody_replay_with_saga_finalizer_scope",
            "BRANCH-PLAN-PARAMS-EXECUTION-SCOPE-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::ExecutionScopeMismatchForCrashPolicy {
                crash_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
                execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
        ),
        (
            "custody_replay_with_saga_compensation_scope",
            "BRANCH-PLAN-PARAMS-EXECUTION-SCOPE-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::ExecutionScopeMismatchForCrashPolicy {
                crash_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
                execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
        ),
        (
            "finalizer_retry_with_stage_execution_scope",
            "BRANCH-PLAN-PARAMS-EXECUTION-SCOPE-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    crash_repetition_policy: Some(
                        ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                    ),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::ExecutionScopeMismatchForCrashPolicy {
                crash_policy: ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
        ),
        (
            "finalizer_retry_with_inner_family_call_scope",
            "BRANCH-PLAN-PARAMS-EXECUTION-SCOPE-MISMATCH",
            build_claim_stage_plan_parameters_constructor_params(
                ClaimStagePlanParametersConstructorParamsOverrides {
                    crash_repetition_policy: Some(
                        ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                    ),
                    execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                    ..Default::default()
                },
            ),
            ClaimStageDeclarationError::ExecutionScopeMismatchForCrashPolicy {
                crash_policy: ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
                execution_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch, params, expected)| {
            (
                case_name,
                branch,
                ClaimStagePlanParameters::try_new(params),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch, outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected), "{case_name} ({branch})");
    }
} // plan_parameters_refuse_out_of_bounds_and_disallowed_policy_combinations

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-PLAN-PARAMS-VALID
/// Contract: ClaimStagePlanParameters::try_new admits valid configurations across all five operations, both crash policies, and boundary values and exposes every field via const fn readers.
/// Arrange: valid ClaimEscrow (with handover + Compensable/IdempotentFinalizerRetry/SagaCompensation) and constructor params for AddSidecar, PublishSuccessor, ReplaceCredential, and RetireParameterSet at boundary values.
/// Act: construct ClaimStagePlanParameters via build_claim_stage_plan_parameters and ClaimStagePlanParameters::try_new and inspect all 14 const fn readers.
/// Assert: all valid configurations return Ok and every reader returns its exact admitted field value.
#[test]
fn plan_parameters_admit_valid_configurations_and_expose_all_readers() {
    // Arrange
    let add_sidecar_params = build_claim_stage_plan_parameters_constructor_params(
        ClaimStagePlanParametersConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::AddSidecar),
            finality_mode: Some(ClaimStageFinalityMode::Resumable),
            sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
            parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
            live_parameter_set_count: Some(1),
            execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let publish_successor_params = build_claim_stage_plan_parameters_constructor_params(
        ClaimStagePlanParametersConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::PublishSuccessor),
            sidecar_mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
            parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
            live_parameter_set_count: Some(MIN_LIVE_PARAMETER_SETS_AT_CLAIM),
            ..Default::default()
        },
    );
    let replace_credential_params = build_claim_stage_plan_parameters_constructor_params(
        ClaimStagePlanParametersConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::ReplaceCredential),
            finality_mode: Some(ClaimStageFinalityMode::Resumable),
            sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
            parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
            live_parameter_set_count: Some(1),
            ..Default::default()
        },
    );
    let retire_params = build_claim_stage_plan_parameters_constructor_params(
        ClaimStagePlanParametersConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::RetireParameterSet),
            finality_mode: Some(ClaimStageFinalityMode::Terminal),
            sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
            parameter_set_lifecycle_action: Some(
                ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
            ),
            live_parameter_set_count: Some(1),
            ..Default::default()
        },
    );

    // Act
    let built = build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
        issuance_handover_policy: Some(IssuanceHandoverPolicy::EncryptedWithCompatibilityProof),
        crash_repetition_policy: Some(ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry),
        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
        caip2_namespace: Some(Caip2ChainNamespace::Eip155),
        max_claim_set_records: Some(MIN_CLAIM_SET_RECORD_COUNT),
        live_parameter_set_count: Some(MAX_LIVE_PARAMETER_SETS_PER_ASSET),
        max_voucher_validity_window_seconds: Some(MIN_VOUCHER_VALIDITY_WINDOW_SECONDS),
        ..Default::default()
    });
    let add_sidecar_result = ClaimStagePlanParameters::try_new(add_sidecar_params);
    let publish_successor_result = ClaimStagePlanParameters::try_new(publish_successor_params);
    let replace_credential_result = ClaimStagePlanParameters::try_new(replace_credential_params);
    let retire_result = ClaimStagePlanParameters::try_new(retire_params);
    let policy_readers = (
        built.operation(),
        built.finality_mode(),
        built.crash_repetition_policy(),
        built.first_finder_dependency(),
        built.issuance_handover_policy(),
        built.verifier_key_status_policy(),
        built.sidecar_mutation_policy(),
        built.parameter_set_lifecycle_action(),
    );
    let bound_readers = (
        built.caip2_namespace(),
        built.max_claim_set_records(),
        built.live_parameter_set_count(),
        built.max_voucher_validity_window_seconds(),
        built.execution_scope(),
        built.outcome_record_version(),
    );

    // Assert
    let add_sidecar = add_sidecar_result.expect("valid AddSidecar plan parameters");
    let publish_successor =
        publish_successor_result.expect("valid PublishSuccessor plan parameters");
    let replace_credential =
        replace_credential_result.expect("valid ReplaceCredential plan parameters");
    let retire = retire_result.expect("valid RetireParameterSet plan parameters");
    assert_eq!(
        policy_readers,
        (
            ClaimStageOperation::ClaimEscrow,
            ClaimStageFinalityMode::Compensable,
            ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            FirstFinderDependencyPolicy::Independent,
            IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            VerifierKeyStatusPolicy::ActiveWithinWindow,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::RegisterAndMarkLive,
        )
    );
    assert_eq!(
        bound_readers,
        (
            Caip2ChainNamespace::Eip155,
            MIN_CLAIM_SET_RECORD_COUNT,
            MAX_LIVE_PARAMETER_SETS_PER_ASSET,
            MIN_VOUCHER_VALIDITY_WINDOW_SECONDS,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            SettlementOutcomeRecordVersion::V1,
        )
    );
    assert_eq!(add_sidecar.operation(), ClaimStageOperation::AddSidecar);
    assert_eq!(add_sidecar.live_parameter_set_count(), 1);
    assert_eq!(
        publish_successor.operation(),
        ClaimStageOperation::PublishSuccessor
    );
    assert_eq!(
        publish_successor.live_parameter_set_count(),
        MIN_LIVE_PARAMETER_SETS_AT_CLAIM
    );
    assert_eq!(
        replace_credential.operation(),
        ClaimStageOperation::ReplaceCredential
    );
    assert_eq!(replace_credential.live_parameter_set_count(), 1);
    assert_eq!(retire.operation(), ClaimStageOperation::RetireParameterSet);
    assert_eq!(retire.finality_mode(), ClaimStageFinalityMode::Terminal);
} // plan_parameters_admit_valid_configurations_and_expose_all_readers
