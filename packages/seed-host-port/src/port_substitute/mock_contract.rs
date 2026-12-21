//! Reusable `test-support` builders for port-contract harness/runner structs and production-typed function mock [`mock_run_seed_host_port_contract`] in [`super`].

use std::collections::BTreeSet;
use std::future::ready;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_retention_and_lease_policy,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::call::{
    SeedHostContractEntryMode, SeedHostContractRegressionCase, SeedHostMemberHandle,
};
use crate::declaration::{
    SeedHostDeclaration, SeedHostDeclarationOverrides, SeedHostIdentifier, SeedHostObjectRole,
    build_seed_host_declaration,
};
use crate::reconcile::SeedHostReconcileDeps;

use super::interface::{
    AdvanceSeedHostContractClockParams, AdvanceSeedHostContractClockPayload, ChallengeFaultStaged,
    InFlightInterruptionStaged, InterruptInFlightStageParams, InterruptInFlightStagePayload,
    PrepareSeedHostContractSubjectParams, PrepareSeedHostContractSubjectPayload,
    PreparedSeedHostContractSubject, ReadPortSubjectDeclarationParams,
    ReadPortSubjectDeclarationPayload, RunSeedHostPortContractFn,
    SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX, SeedHostChallengeSimulationMode,
    SeedHostPortContractFuture, SeedHostPortContractPayload, SeedHostPortContractProfile,
    SeedHostPortContractReport, SeedHostPortContractRunnerDeps, SeedHostPortContractRunnerParams,
    SharedSeedHostPortContractClock, SharedSeedHostPortContractFaultInjector,
    SharedSeedHostPortContractSubjectFactory, StageContractChallengeFaultParams,
    StageContractChallengeFaultPayload,
};
use super::mock::{DEFAULT_INITIAL_UNIX_MILLIS, build_default_store_namespace};

const DEFAULT_CONTRACT_CLOCK_STEP_MILLIS: u64 = 10_000_u64;
const DEFAULT_PROPTEST_CASES: u32 = 2_u32;
const DEFAULT_DETERMINISTIC_SEED: [u8; 32] = [0x6D_u8; 32];
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 7_u16;
const DEFAULT_VERIFIED_CASE_COUNT: u32 = 28_u32;

fn build_default_public_outcome_form() -> IdempotencyOutcomeRecordForm {
    let slot = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: slot,
    })
}

fn build_default_contract_store_plan_params() -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_default_store_namespace(),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

/// Optional field overrides for [`build_advance_seed_host_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceSeedHostContractClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceSeedHostContractClockParams`].
#[must_use]
pub const fn build_advance_seed_host_contract_clock_params(
    overrides: AdvanceSeedHostContractClockParamsOverrides,
) -> AdvanceSeedHostContractClockParams {
    AdvanceSeedHostContractClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CONTRACT_CLOCK_STEP_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_seed_host_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceSeedHostContractClockPayloadOverrides;

/// Builds valid [`AdvanceSeedHostContractClockPayload`].
#[must_use]
pub const fn build_advance_seed_host_contract_clock_payload(
    _overrides: AdvanceSeedHostContractClockPayloadOverrides,
) -> AdvanceSeedHostContractClockPayload {
    AdvanceSeedHostContractClockPayload
}

/// Optional field overrides for [`build_stage_contract_challenge_fault_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StageContractChallengeFaultParamsOverrides {
    /// Optional replacement `mode`.
    pub mode: Option<SeedHostChallengeSimulationMode>,
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
}

/// Builds valid [`StageContractChallengeFaultParams`].
#[must_use]
pub const fn build_stage_contract_challenge_fault_params(
    overrides: StageContractChallengeFaultParamsOverrides,
) -> StageContractChallengeFaultParams {
    StageContractChallengeFaultParams {
        mode: match overrides.mode {
            Some(mode) => mode,
            None => SeedHostChallengeSimulationMode::AuthenticCustody,
        },
        object_role: match overrides.object_role {
            Some(role) => role,
            None => SeedHostObjectRole::Ciphertext,
        },
    }
}

/// Optional field overrides for [`build_stage_contract_challenge_fault_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StageContractChallengeFaultPayloadOverrides {
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRoot>,
}

/// Builds valid [`StageContractChallengeFaultPayload`].
#[must_use]
pub fn build_stage_contract_challenge_fault_payload(
    overrides: StageContractChallengeFaultPayloadOverrides,
) -> StageContractChallengeFaultPayload {
    StageContractChallengeFaultPayload {
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_challenge_fault_staged`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChallengeFaultStagedOverrides {
    /// Optional replacement `mode`.
    pub mode: Option<SeedHostChallengeSimulationMode>,
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
}

/// Builds valid [`ChallengeFaultStaged`].
#[must_use]
pub const fn build_challenge_fault_staged(
    overrides: ChallengeFaultStagedOverrides,
) -> ChallengeFaultStaged {
    ChallengeFaultStaged {
        mode: match overrides.mode {
            Some(mode) => mode,
            None => SeedHostChallengeSimulationMode::AuthenticCustody,
        },
        object_role: match overrides.object_role {
            Some(role) => role,
            None => SeedHostObjectRole::Ciphertext,
        },
    }
}

/// Optional field overrides for [`build_interrupt_in_flight_stage_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterruptInFlightStageParamsOverrides {
    /// Optional replacement `enabled`.
    pub enabled: Option<bool>,
}

/// Builds valid [`InterruptInFlightStageParams`].
#[must_use]
pub const fn build_interrupt_in_flight_stage_params(
    overrides: InterruptInFlightStageParamsOverrides,
) -> InterruptInFlightStageParams {
    InterruptInFlightStageParams {
        enabled: match overrides.enabled {
            Some(enabled) => enabled,
            None => false,
        },
    }
}

/// Optional field overrides for [`build_interrupt_in_flight_stage_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterruptInFlightStagePayloadOverrides;

/// Builds valid [`InterruptInFlightStagePayload`].
#[must_use]
pub const fn build_interrupt_in_flight_stage_payload(
    _overrides: InterruptInFlightStagePayloadOverrides,
) -> InterruptInFlightStagePayload {
    InterruptInFlightStagePayload
}

/// Optional field overrides for [`build_in_flight_interruption_staged`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InFlightInterruptionStagedOverrides {
    /// Optional replacement `enabled`.
    pub enabled: Option<bool>,
}

/// Builds valid [`InFlightInterruptionStaged`].
#[must_use]
pub const fn build_in_flight_interruption_staged(
    overrides: InFlightInterruptionStagedOverrides,
) -> InFlightInterruptionStaged {
    InFlightInterruptionStaged {
        enabled: match overrides.enabled {
            Some(enabled) => enabled,
            None => false,
        },
    }
}

/// Optional field overrides for [`build_read_port_subject_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadPortSubjectDeclarationParamsOverrides;

/// Builds valid [`ReadPortSubjectDeclarationParams`].
#[must_use]
pub const fn build_read_port_subject_declaration_params(
    _overrides: ReadPortSubjectDeclarationParamsOverrides,
) -> ReadPortSubjectDeclarationParams {
    ReadPortSubjectDeclarationParams
}

/// Optional field overrides for [`build_read_port_subject_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadPortSubjectDeclarationPayloadOverrides;

/// Builds valid [`ReadPortSubjectDeclarationPayload`].
#[must_use]
pub const fn build_read_port_subject_declaration_payload(
    _overrides: ReadPortSubjectDeclarationPayloadOverrides,
) -> ReadPortSubjectDeclarationPayload {
    ReadPortSubjectDeclarationPayload
}

/// Optional field overrides for [`build_prepare_seed_host_contract_subject_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareSeedHostContractSubjectParamsOverrides {
    /// Optional replacement `declaration`.
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`PrepareSeedHostContractSubjectParams`].
#[must_use]
pub fn build_prepare_seed_host_contract_subject_params(
    overrides: PrepareSeedHostContractSubjectParamsOverrides,
) -> PrepareSeedHostContractSubjectParams {
    PrepareSeedHostContractSubjectParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_prepare_seed_host_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareSeedHostContractSubjectPayloadOverrides;

/// Builds valid [`PrepareSeedHostContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_seed_host_contract_subject_payload(
    _overrides: PrepareSeedHostContractSubjectPayloadOverrides,
) -> PrepareSeedHostContractSubjectPayload {
    PrepareSeedHostContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_seed_host_contract_subject`].
#[derive(Clone, Default)]
pub struct PreparedSeedHostContractSubjectOverrides {
    /// Optional replacement `declaration`.
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement `store_identifier`.
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `store_plan_params`.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement `expected_outcome_form`.
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional explicit `Option<SharedSeedHostPortContractFaultInjector>`.
    pub fault_injector: Option<Option<SharedSeedHostPortContractFaultInjector>>,
}

/// Builds valid [`PreparedSeedHostContractSubject`] over handed collaborators.
#[must_use]
pub fn build_prepared_seed_host_contract_subject(
    member_handle: SeedHostMemberHandle,
    reconcile_deps: SeedHostReconcileDeps,
    clock_controller: SharedSeedHostPortContractClock,
    overrides: PreparedSeedHostContractSubjectOverrides,
) -> PreparedSeedHostContractSubject {
    PreparedSeedHostContractSubject {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
        member_handle,
        reconcile_deps,
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_contract_store_plan_params),
        expected_outcome_form: overrides
            .expected_outcome_form
            .unwrap_or_else(build_default_public_outcome_form),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        clock_controller,
        fault_injector: overrides.fault_injector.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_port_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedHostPortContractRunnerDepsOverrides;

/// Builds valid [`SeedHostPortContractRunnerDeps`] over the handed `subject_factory` collaborator.
#[must_use]
pub fn build_seed_host_port_contract_runner_deps(
    subject_factory: SharedSeedHostPortContractSubjectFactory,
    _overrides: SeedHostPortContractRunnerDepsOverrides,
) -> SeedHostPortContractRunnerDeps {
    SeedHostPortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_seed_host_port_contract_runner_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostPortContractRunnerParamsOverrides {
    /// Optional replacement `entry_modes`.
    pub entry_modes: Option<BTreeSet<SeedHostContractEntryMode>>,
    /// Optional replacement `profile`.
    pub profile: Option<SeedHostPortContractProfile>,
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<[u8; 32]>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`SeedHostPortContractRunnerParams`].
#[must_use]
pub fn build_seed_host_port_contract_runner_params(
    overrides: SeedHostPortContractRunnerParamsOverrides,
) -> SeedHostPortContractRunnerParams {
    SeedHostPortContractRunnerParams {
        entry_modes: overrides.entry_modes.unwrap_or_else(|| {
            BTreeSet::from([
                SeedHostContractEntryMode::FamilyCall,
                SeedHostContractEntryMode::DirectPort,
            ])
        }),
        profile: overrides
            .profile
            .unwrap_or(SeedHostPortContractProfile::DeterministicPackageCheck),
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_PROPTEST_CASES),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_DETERMINISTIC_SEED),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_seed_host_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostPortContractPayloadOverrides {
    /// Optional replacement `producer_regressions`.
    pub producer_regressions: Option<Vec<SeedHostContractRegressionCase>>,
    /// Optional replacement `consumer_regressions`.
    pub consumer_regressions: Option<Vec<SeedHostContractRegressionCase>>,
}

/// Builds valid [`SeedHostPortContractPayload`].
#[must_use]
pub fn build_seed_host_port_contract_payload(
    overrides: SeedHostPortContractPayloadOverrides,
) -> SeedHostPortContractPayload {
    SeedHostPortContractPayload {
        producer_regressions: overrides.producer_regressions.unwrap_or_default(),
        consumer_regressions: overrides.consumer_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_seed_host_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedHostPortContractReportOverrides {
    /// Optional replacement `member_id`.
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement `profile`.
    pub profile: Option<SeedHostPortContractProfile>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
}

/// Builds valid [`SeedHostPortContractReport`].
#[must_use]
pub const fn build_seed_host_port_contract_report(
    overrides: SeedHostPortContractReportOverrides,
) -> SeedHostPortContractReport {
    SeedHostPortContractReport {
        member_id: match overrides.member_id {
            Some(id) => id,
            None => SeedHostIdentifier::Owned,
        },
        profile: match overrides.profile {
            Some(profile) => profile,
            None => SeedHostPortContractProfile::DeterministicPackageCheck,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        verified_case_count: match overrides.verified_case_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CASE_COUNT,
        },
    }
}

/// Production-typed function mock implementing [`RunSeedHostPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_seed_host_port_contract<'a>(
    _deps: &'a SeedHostPortContractRunnerDeps,
    params: SeedHostPortContractRunnerParams,
    _payload: SeedHostPortContractPayload,
) -> SeedHostPortContractFuture<'a> {
    let _signature_check: RunSeedHostPortContractFn = mock_run_seed_host_port_contract;
    Box::pin(ready(Ok(build_seed_host_port_contract_report(
        SeedHostPortContractReportOverrides {
            profile: Some(params.profile),
            ..Default::default()
        },
    ))))
}
