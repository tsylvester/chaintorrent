//! Validated constructor and `const fn` readers for [`super::ClaimStagePlanParameters`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface_error::ClaimStageDeclarationError;
use super::interface_forms::{
    ClaimStagePlanParameters, ClaimStagePlanParametersConstructorParams,
    ClaimStagePlanParametersReturn,
};
use super::interface_identifiers::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageOperation,
    FirstFinderDependencyPolicy, IssuanceHandoverPolicy, MAX_CLAIM_SET_RECORD_COUNT,
    MAX_LIVE_PARAMETER_SETS_PER_ASSET, MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
    MIN_CLAIM_SET_RECORD_COUNT, MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
    MIN_VOUCHER_VALIDITY_WINDOW_SECONDS, ParameterSetLifecycleAction, SidecarMutationPolicy,
    VerifierKeyStatusPolicy,
};

const fn min_live_parameter_sets_for_operation(operation: ClaimStageOperation) -> u16 {
    match operation {
        ClaimStageOperation::ClaimEscrow | ClaimStageOperation::PublishSuccessor => {
            MIN_LIVE_PARAMETER_SETS_AT_CLAIM
        }
        ClaimStageOperation::AddSidecar
        | ClaimStageOperation::ReplaceCredential
        | ClaimStageOperation::RetireParameterSet => 1_u16,
    }
}

const fn expected_sidecar_mutation_policy(operation: ClaimStageOperation) -> SidecarMutationPolicy {
    match operation {
        ClaimStageOperation::AddSidecar => SidecarMutationPolicy::AppendForNewlyLiveSet,
        ClaimStageOperation::PublishSuccessor => SidecarMutationPolicy::FullLiveSetCoverage,
        ClaimStageOperation::ClaimEscrow
        | ClaimStageOperation::ReplaceCredential
        | ClaimStageOperation::RetireParameterSet => SidecarMutationPolicy::Unchanged,
    }
}

const fn expected_lifecycle_action(operation: ClaimStageOperation) -> ParameterSetLifecycleAction {
    match operation {
        ClaimStageOperation::ClaimEscrow => ParameterSetLifecycleAction::RegisterAndMarkLive,
        ClaimStageOperation::AddSidecar
        | ClaimStageOperation::PublishSuccessor
        | ClaimStageOperation::ReplaceCredential => ParameterSetLifecycleAction::PreserveLive,
        ClaimStageOperation::RetireParameterSet => {
            ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements
        }
    }
}

const fn execution_scope_matches_crash_policy(
    crash_policy: ClaimStageCrashRepetitionPolicy,
    execution_scope: ExecutionIdempotencyScopeKind,
) -> bool {
    match (crash_policy, execution_scope) {
        (
            ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::InnerFamilyCall,
        )
        | (
            ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            ExecutionIdempotencyScopeKind::SagaFinalizer
            | ExecutionIdempotencyScopeKind::SagaCompensation,
        ) => true,
        (
            ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
            ExecutionIdempotencyScopeKind::SagaFinalizer
            | ExecutionIdempotencyScopeKind::SagaCompensation,
        )
        | (
            ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ) => false,
    }
}

impl ClaimStagePlanParameters {
    /// Validates bounds, handover admission, sidecar mutation policy, parameter-set lifecycle action, finality-to-crash-policy alignment, and execution scope before constructing [`ClaimStagePlanParameters`].
    pub fn try_new(
        params: ClaimStagePlanParametersConstructorParams,
    ) -> ClaimStagePlanParametersReturn {
        if params.max_claim_set_records < MIN_CLAIM_SET_RECORD_COUNT
            || params.max_claim_set_records > MAX_CLAIM_SET_RECORD_COUNT
        {
            return Err(ClaimStageDeclarationError::ClaimSetRecordCountOutOfBounds {
                actual_count: params.max_claim_set_records,
                min_count: MIN_CLAIM_SET_RECORD_COUNT,
                max_count: MAX_CLAIM_SET_RECORD_COUNT,
            });
        }

        let min_live_sets = min_live_parameter_sets_for_operation(params.operation);
        if params.live_parameter_set_count < min_live_sets
            || params.live_parameter_set_count > MAX_LIVE_PARAMETER_SETS_PER_ASSET
        {
            return Err(
                ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds {
                    operation: params.operation,
                    actual_count: params.live_parameter_set_count,
                    min_count: min_live_sets,
                    max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
                },
            );
        }

        if params.max_voucher_validity_window_seconds < MIN_VOUCHER_VALIDITY_WINDOW_SECONDS
            || params.max_voucher_validity_window_seconds > MAX_VOUCHER_VALIDITY_WINDOW_SECONDS
        {
            return Err(
                ClaimStageDeclarationError::VoucherValidityWindowOutOfBounds {
                    actual_seconds: params.max_voucher_validity_window_seconds,
                    min_seconds: MIN_VOUCHER_VALIDITY_WINDOW_SECONDS,
                    max_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
                },
            );
        }

        if params.issuance_handover_policy
            == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof
            && !params.operation.admits_optional_issuance_handover()
        {
            return Err(
                ClaimStageDeclarationError::HandoverNotAdmittedForOperation {
                    operation: params.operation,
                    handover_policy: params.issuance_handover_policy,
                },
            );
        }

        if params.sidecar_mutation_policy != expected_sidecar_mutation_policy(params.operation) {
            return Err(ClaimStageDeclarationError::SidecarMutationPolicyMismatch {
                operation: params.operation,
                actual_policy: params.sidecar_mutation_policy,
            });
        }

        if params.parameter_set_lifecycle_action != expected_lifecycle_action(params.operation) {
            return Err(
                ClaimStageDeclarationError::ParameterSetLifecycleActionMismatch {
                    operation: params.operation,
                    actual_action: params.parameter_set_lifecycle_action,
                },
            );
        }

        if params.crash_repetition_policy
            == ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry
            && !params.finality_mode.requires_finalizer_and_compensation()
        {
            return Err(
                ClaimStageDeclarationError::FinalizerRetryRequiresCompensableFinality {
                    finality_mode: params.finality_mode,
                },
            );
        }

        if !execution_scope_matches_crash_policy(
            params.crash_repetition_policy,
            params.execution_scope,
        ) {
            return Err(
                ClaimStageDeclarationError::ExecutionScopeMismatchForCrashPolicy {
                    crash_policy: params.crash_repetition_policy,
                    execution_scope: params.execution_scope,
                },
            );
        }

        Ok(Self {
            operation: params.operation,
            finality_mode: params.finality_mode,
            crash_repetition_policy: params.crash_repetition_policy,
            first_finder_dependency: params.first_finder_dependency,
            issuance_handover_policy: params.issuance_handover_policy,
            verifier_key_status_policy: params.verifier_key_status_policy,
            sidecar_mutation_policy: params.sidecar_mutation_policy,
            parameter_set_lifecycle_action: params.parameter_set_lifecycle_action,
            caip2_namespace: params.caip2_namespace,
            max_claim_set_records: params.max_claim_set_records,
            live_parameter_set_count: params.live_parameter_set_count,
            max_voucher_validity_window_seconds: params.max_voucher_validity_window_seconds,
            execution_scope: params.execution_scope,
            outcome_record_version: params.outcome_record_version,
        })
    }

    /// Returns the declared claim-stage operation.
    #[must_use]
    pub const fn operation(&self) -> ClaimStageOperation {
        self.operation
    }

    /// Returns the declared irreversible-stage finality mode.
    #[must_use]
    pub const fn finality_mode(&self) -> ClaimStageFinalityMode {
        self.finality_mode
    }

    /// Returns the declared crash-repetition recovery policy.
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> ClaimStageCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Returns the First-Finder independence policy (`PC-04`).
    #[must_use]
    pub const fn first_finder_dependency(&self) -> FirstFinderDependencyPolicy {
        self.first_finder_dependency
    }

    /// Returns the optional escrow issuance-secret handover policy (`CD-06`).
    #[must_use]
    pub const fn issuance_handover_policy(&self) -> IssuanceHandoverPolicy {
        self.issuance_handover_policy
    }

    /// Returns the verifier attestation key status policy (`PC-07`).
    #[must_use]
    pub const fn verifier_key_status_policy(&self) -> VerifierKeyStatusPolicy {
        self.verifier_key_status_policy
    }

    /// Returns the sidecar mutation policy (`LC-09`).
    #[must_use]
    pub const fn sidecar_mutation_policy(&self) -> SidecarMutationPolicy {
        self.sidecar_mutation_policy
    }

    /// Returns the parameter-set lifecycle action (`PC-05`, `CD-06`, `LC-09`).
    #[must_use]
    pub const fn parameter_set_lifecycle_action(&self) -> ParameterSetLifecycleAction {
        self.parameter_set_lifecycle_action
    }

    /// Returns the settlement `CAIP-2` chain namespace.
    #[must_use]
    pub const fn caip2_namespace(&self) -> Caip2ChainNamespace {
        self.caip2_namespace
    }

    /// Returns the bounded claim-set batch record ceiling (`PC-06`).
    #[must_use]
    pub const fn max_claim_set_records(&self) -> u32 {
        self.max_claim_set_records
    }

    /// Returns the declared count of simultaneously live parameter sets on the asset.
    #[must_use]
    pub const fn live_parameter_set_count(&self) -> u16 {
        self.live_parameter_set_count
    }

    /// Returns the bounded `CT-CLAIM-VOUCHER-V1` voucher validity window ceiling in seconds (`PC-03`, `PC-07`).
    #[must_use]
    pub const fn max_voucher_validity_window_seconds(&self) -> u64 {
        self.max_voucher_validity_window_seconds
    }

    /// Returns the non-`SagaRun` durable execution idempotency scope.
    #[must_use]
    pub const fn execution_scope(&self) -> ExecutionIdempotencyScopeKind {
        self.execution_scope
    }

    /// Returns the additive settlement outcome-record schema version.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }
}
