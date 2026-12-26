//! `test-support` contract-runner bounds, closed check/mode identifiers, and producer/consumer contract parameter, payload, outcome, error, future, and function-pointer types for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{
    FilesystemIdentifier, FilesystemOutputFormDescriptor, FilesystemStagePlanParams,
};
use crate::error::{FilesystemDisposition, FilesystemError, FilesystemRecoveredInputs};
use crate::port::{FilesystemFreshInput, FilesystemPortCallPayload, FilesystemResumeInput};

use super::interface::CallFilesystemDeps;

/// Minimum `sample_case_count` admitted by [`super::run_filesystem_producer_contract`] and [`super::run_filesystem_consumer_contract`] (`1`).
pub const MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES: u32 = 1;

/// Default `sample_case_count` used by contract-runner parameter builders (`16`).
pub const DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES: u32 = 16;

/// Maximum `sample_case_count` admitted per stage plan (`256`), capping seeded `proptest` sample generation in time and heap allocation.
pub const MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES: u32 = 256;

/// Maximum number of `FilesystemStagePlanParams` items admitted in `admitted_stage_plans` per contract run (`64`).
pub const MAX_FILESYSTEM_CONTRACT_STAGE_PLANS: usize = 64;

/// Closed identifier classifying each check phase executed by [`super::run_filesystem_producer_contract`] and [`super::run_filesystem_consumer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v3, BRANCH-CLOSED-SET-ORDER-AND-IDENTIFIERS
/// // Contract: FilesystemContractCheckKind and MockFilesystemPortMode order strictly in ascending ALL and nonzero wire_code order with distinct snake-case names.
/// // Arrange: FilesystemContractCheckKind::ALL and MockFilesystemPortMode::ALL slices.
/// // Act: collect both slices into BTreeSet and inspect adjacent Ord, wire_code(), and name() projections.
/// // Assert: BTreeSet traversal equals ALL, every adjacent pair ascends strictly in Ord and wire_code across 1..=8 and 1..=6, and endpoint name() and wire_code() projections match declared spellings and codes.
/// use std::collections::BTreeSet;
/// use filesystem_port::call::{FilesystemContractCheckKind, MockFilesystemPortMode};
///
/// // Arrange
/// let checks = FilesystemContractCheckKind::ALL;
/// let modes = MockFilesystemPortMode::ALL;
///
/// // Act
/// let check_set: BTreeSet<FilesystemContractCheckKind> = checks.into_iter().collect();
/// let mode_set: BTreeSet<MockFilesystemPortMode> = modes.into_iter().collect();
///
/// // Assert
/// assert_eq!(check_set.into_iter().collect::<Vec<_>>(), checks);
/// assert_eq!(mode_set.into_iter().collect::<Vec<_>>(), modes);
/// assert!(checks.windows(2).all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()));
/// assert!(modes.windows(2).all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()));
/// assert_eq!(checks[0].name(), "stage_plan_admission");
/// assert_eq!(checks[0].wire_code(), 1_u8);
/// assert_eq!(checks[7].name(), "single_use_input_move_recovery");
/// assert_eq!(checks[7].wire_code(), 8_u8);
/// assert_eq!(modes[0].name(), "conformant_echo");
/// assert_eq!(modes[0].wire_code(), 1_u8);
/// assert_eq!(modes[5].name(), "drop_recovery_or_wrong_disposition");
/// assert_eq!(modes[5].wire_code(), 6_u8);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemContractCheckKind {
    /// Member declaration stage-plan admission and accepted-form execution check (`"stage_plan_admission"`, wire code `1_u8`).
    StagePlanAdmission,
    /// Seeded `Fresh` envelope output-conformance check (`"fresh_producer_conformance"`, wire code `2_u8`).
    FreshProducerConformance,
    /// Eligible `ResumeByKey` envelope output-conformance check (`"resume_producer_conformance"`, wire code `3_u8`).
    ResumeProducerConformance,
    /// Unaccepted closed form-descriptor refusal check (`"unaccepted_descriptor_refusal"`, wire code `4_u8`).
    UnacceptedDescriptorRefusal,
    /// Lower and upper declared-bound acceptance check (`"at_declared_bound_acceptance"`, wire code `5_u8`).
    AtDeclaredBoundAcceptance,
    /// Just-outside-declared-bound `ValueRefusal` check (`"outside_declared_bound_refusal"`, wire code `6_u8`).
    OutsideDeclaredBoundRefusal,
    /// Malformed product encoding and cross-slot decoded-value disagreement refusal check (`"malformed_product_value_refusal"`, wire code `7_u8`).
    MalformedProductValueRefusal,
    /// Lossless pre-custody single-use and custody-secret move recovery check (`"single_use_input_move_recovery"`, wire code `8_u8`).
    SingleUseInputMoveRecovery,
}

impl FilesystemContractCheckKind {
    /// All closed [`FilesystemContractCheckKind`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=8_u8`).
    pub const ALL: [Self; 8] = [
        Self::StagePlanAdmission,
        Self::FreshProducerConformance,
        Self::ResumeProducerConformance,
        Self::UnacceptedDescriptorRefusal,
        Self::AtDeclaredBoundAcceptance,
        Self::OutsideDeclaredBoundRefusal,
        Self::MalformedProductValueRefusal,
        Self::SingleUseInputMoveRecovery,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StagePlanAdmission => "stage_plan_admission",
            Self::FreshProducerConformance => "fresh_producer_conformance",
            Self::ResumeProducerConformance => "resume_producer_conformance",
            Self::UnacceptedDescriptorRefusal => "unaccepted_descriptor_refusal",
            Self::AtDeclaredBoundAcceptance => "at_declared_bound_acceptance",
            Self::OutsideDeclaredBoundRefusal => "outside_declared_bound_refusal",
            Self::MalformedProductValueRefusal => "malformed_product_value_refusal",
            Self::SingleUseInputMoveRecovery => "single_use_input_move_recovery",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`, with `0_u8` unused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StagePlanAdmission => 1,
            Self::FreshProducerConformance => 2,
            Self::ResumeProducerConformance => 3,
            Self::UnacceptedDescriptorRefusal => 4,
            Self::AtDeclaredBoundAcceptance => 5,
            Self::OutsideDeclaredBoundRefusal => 6,
            Self::MalformedProductValueRefusal => 7,
            Self::SingleUseInputMoveRecovery => 8,
        }
    }
}

/// Closed deterministic simulation mode governing [`super::MockFilesystemPort`] behavior in `test` and `test-support` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MockFilesystemPortMode {
    /// Enforces all pre-effect acceptance, bound, receipt-decoder, cross-slot value, and move-recovery invariants and echoes a conformant [`crate::port::FilesystemOutput`] (`"conformant_echo"`, wire code `1_u8`).
    ConformantEcho,
    /// Propagates a deterministic [`FilesystemError`] carrying [`crate::error::SyntheticFilesystemMemberError`] (`"propagate_synthetic_member_failure"`, wire code `2_u8`).
    PropagateSyntheticMemberFailure,
    /// Emits a [`crate::port::FilesystemOutput`] whose `output_form` disagrees with the stage's accepted `FilesystemOutputFormDescriptor` (`"emit_mismatched_output_form"`, wire code `3_u8`).
    EmitMismatchedOutputForm,
    /// Simulates a defective port admitting unaccepted closed descriptors or outside-bound inputs (`"admit_unaccepted_or_outside_bound"`, wire code `4_u8`).
    AdmitUnacceptedOrOutsideBound,
    /// Simulates a defective port admitting malformed product encodings or cross-slot value disagreements (`"admit_malformed_or_mismatched_value"`, wire code `5_u8`).
    AdmitMalformedOrMismatchedValue,
    /// Simulates a defective port omitting pre-custody wrapper recovery or returning a non-`ValueRefusal` disposition (`"drop_recovery_or_wrong_disposition"`, wire code `6_u8`).
    DropRecoveryOrWrongDisposition,
}

impl MockFilesystemPortMode {
    /// All closed [`MockFilesystemPortMode`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::ConformantEcho,
        Self::PropagateSyntheticMemberFailure,
        Self::EmitMismatchedOutputForm,
        Self::AdmitUnacceptedOrOutsideBound,
        Self::AdmitMalformedOrMismatchedValue,
        Self::DropRecoveryOrWrongDisposition,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConformantEcho => "conformant_echo",
            Self::PropagateSyntheticMemberFailure => "propagate_synthetic_member_failure",
            Self::EmitMismatchedOutputForm => "emit_mismatched_output_form",
            Self::AdmitUnacceptedOrOutsideBound => "admit_unaccepted_or_outside_bound",
            Self::AdmitMalformedOrMismatchedValue => "admit_malformed_or_mismatched_value",
            Self::DropRecoveryOrWrongDisposition => "drop_recovery_or_wrong_disposition",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, with `0_u8` unused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ConformantEcho => 1,
            Self::PropagateSyntheticMemberFailure => 2,
            Self::EmitMismatchedOutputForm => 3,
            Self::AdmitUnacceptedOrOutsideBound => 4,
            Self::AdmitMalformedOrMismatchedValue => 5,
            Self::DropRecoveryOrWrongDisposition => 6,
        }
    }
}

/// Deterministic seeded runner parameters for [`super::run_filesystem_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemProducerContractParams {
    /// Target registered [`FilesystemIdentifier`] in [`CallFilesystemDeps`].
    pub identifier: FilesystemIdentifier,
    /// Per-plan `proptest` sample case count (`MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES`).
    pub sample_case_count: u32,
    /// Deterministic `32`-byte ChaCha RNG seed driving reproducible sample generation.
    pub deterministic_seed: [u8; 32],
}

/// Ordered sequence of admitted stage plans executed by [`super::run_filesystem_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemProducerContractPayload {
    /// Ordered stage plans (`1..=MAX_FILESYSTEM_CONTRACT_STAGE_PLANS`), held as `Vec` so directory, write, and `ResumeByKey` sequences execute in deterministic caller-declared replay order with repeated plans permitted.
    pub admitted_stage_plans: Vec<FilesystemStagePlanParams>,
}

/// Tally summary returned when [`super::run_filesystem_producer_contract`] verifies every stage plan and generated case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemProducerContractSuccessReturn {
    /// Total verified `Fresh` invocation cases across `admitted_stage_plans`.
    pub verified_fresh_cases: u32,
    /// Total verified eligible `ResumeByKey` invocation cases across `admitted_stage_plans`.
    pub verified_resume_cases: u32,
}

/// Move-only secret-free precondition, stage-admission, strategy, call, or output-conformance violation returned by [`super::run_filesystem_producer_contract`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub enum FilesystemProducerContractError {
    /// Requested `identifier` was absent from `deps.members` or miskeyed against `declaration.identifier()`.
    UnregisteredMember {
        /// Unregistered or miskeyed member identifier.
        identifier: FilesystemIdentifier,
    },
    /// `sample_case_count` lay outside `MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES`.
    SampleCaseCountOutOfBounds {
        /// Rejected sample case count.
        actual_count: u32,
        /// Inclusive minimum sample case count (`1`).
        min_count: u32,
        /// Inclusive maximum sample case count (`256`).
        max_count: u32,
    },
    /// `admitted_stage_plans` was empty.
    EmptyAdmittedStagePlans,
    /// `admitted_stage_plans.len()` exceeded `MAX_FILESYSTEM_CONTRACT_STAGE_PLANS` (`64`).
    StagePlanCountExceedsMaximum {
        /// Actual stage plan count presented.
        actual_count: usize,
        /// Inclusive maximum stage plan count (`64`).
        max_count: usize,
    },
    /// Stage plan in `admitted_stage_plans` was refused by `accept_filesystem_stage` against `binding.declaration`.
    PlanNotAdmittedByDeclaration {
        /// Rejected stage plan parameters.
        plan_params: FilesystemStagePlanParams,
        /// Underlying [`FilesystemCompositionRefusal`] carried unchanged.
        refusal: FilesystemCompositionRefusal,
    },
    /// Seeded `proptest` `ValueTree` generation failed.
    StrategyGeneration {
        /// Active contract check phase.
        check_kind: FilesystemContractCheckKind,
        /// Secret-free `proptest` generation failure description.
        reason: String,
    },
    /// `call_filesystem` returned `Err(FilesystemError)` on a stateful-precondition-satisfied `Fresh` or eligible `ResumeByKey` input.
    UnexpectedCallFailure {
        /// Active contract check phase (`FreshProducerConformance` or `ResumeProducerConformance`).
        check_kind: FilesystemContractCheckKind,
        /// Stage plan under execution.
        plan_params: FilesystemStagePlanParams,
        /// Uniquely owned move-only [`FilesystemError`] carried unchanged.
        error: Box<FilesystemError>,
    },
    /// Emitted `FilesystemOutput` disagreed with the stage's computed `FilesystemOutputFormDescriptor`.
    OutputConformanceViolation {
        /// Active contract check phase.
        check_kind: FilesystemContractCheckKind,
        /// Expected stage output form descriptor.
        expected_form: FilesystemOutputFormDescriptor,
        /// Actual output form descriptor carried by `FilesystemOutput`.
        actual_form: FilesystemOutputFormDescriptor,
    },
    /// Checked `u32::checked_add` overflowed a verified case counter.
    CaseCounterOverflow,
}

/// Two-arm return alias for [`super::run_filesystem_producer_contract`].
pub type FilesystemProducerContractReturn =
    Result<FilesystemProducerContractSuccessReturn, FilesystemProducerContractError>;

/// Heap-allocated sendable future returned by [`super::run_filesystem_producer_contract`].
pub type FilesystemProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = FilesystemProducerContractReturn> + Send + 'a>>;

/// Function-pointer alias for [`super::run_filesystem_producer_contract`].
pub type RunFilesystemProducerContractFn =
    for<'a, 'port> fn(
        &'a CallFilesystemDeps<'port>,
        FilesystemProducerContractParams,
        FilesystemProducerContractPayload,
    ) -> FilesystemProducerContractFuture<'a>;

/// Deterministic seeded runner parameters for [`super::run_filesystem_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemConsumerContractParams {
    /// Target registered [`FilesystemIdentifier`] in [`CallFilesystemDeps`].
    pub identifier: FilesystemIdentifier,
    /// Per-plan `proptest` sample case count (`MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES`).
    pub sample_case_count: u32,
    /// Deterministic `32`-byte ChaCha RNG seed driving reproducible sample generation.
    pub deterministic_seed: [u8; 32],
}

/// Ordered sequence of admitted stage plans executed by [`super::run_filesystem_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemConsumerContractPayload {
    /// Ordered stage plans (`1..=MAX_FILESYSTEM_CONTRACT_STAGE_PLANS`), held as `Vec` so multi-stage boundary runs execute in deterministic caller-declared sequence with repeated plans permitted.
    pub admitted_stage_plans: Vec<FilesystemStagePlanParams>,
}

/// Tally summary returned when [`super::run_filesystem_consumer_contract`] verifies accepted forms, unaccepted descriptors, boundary probes, and malformed/mismatched product value refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemConsumerContractSuccessReturn {
    /// Total verified accepted multi-input form cases across `call_filesystem` and `IFilesystemPort::invoke`.
    pub verified_accepted_cases: u32,
    /// Total verified unaccepted closed form-descriptor `ValueRefusal` cases.
    pub verified_unaccepted_descriptor_refusals: u32,
    /// Total verified at-declared-bound acceptances and just-outside-declared-bound `ValueRefusal` cases.
    pub verified_boundary_cases: u32,
    /// Total verified malformed canonical encoding and cross-slot decoded-value `ValueRefusal` cases.
    pub verified_malformed_value_refusals: u32,
}

/// Move-only secret-free precondition, stage-admission, accepted-input, refusal, disposition, or recovery violation returned by [`super::run_filesystem_consumer_contract`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub enum FilesystemConsumerContractError {
    /// Requested `identifier` was absent from `deps.members` or miskeyed against `declaration.identifier()`.
    UnregisteredMember {
        /// Unregistered or miskeyed member identifier.
        identifier: FilesystemIdentifier,
    },
    /// `sample_case_count` lay outside `MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES`.
    SampleCaseCountOutOfBounds {
        /// Rejected sample case count.
        actual_count: u32,
        /// Inclusive minimum sample case count (`1`).
        min_count: u32,
        /// Inclusive maximum sample case count (`256`).
        max_count: u32,
    },
    /// `admitted_stage_plans` was empty.
    EmptyAdmittedStagePlans,
    /// `admitted_stage_plans.len()` exceeded `MAX_FILESYSTEM_CONTRACT_STAGE_PLANS` (`64`).
    StagePlanCountExceedsMaximum {
        /// Actual stage plan count presented.
        actual_count: usize,
        /// Inclusive maximum stage plan count (`64`).
        max_count: usize,
    },
    /// Stage plan in `admitted_stage_plans` was refused by `accept_filesystem_stage` against `binding.declaration`.
    PlanNotAdmittedByDeclaration {
        /// Rejected stage plan parameters.
        plan_params: FilesystemStagePlanParams,
        /// Underlying [`FilesystemCompositionRefusal`] carried unchanged.
        refusal: FilesystemCompositionRefusal,
    },
    /// Seeded `proptest` `ValueTree` generation failed.
    StrategyGeneration {
        /// Active contract check phase.
        check_kind: FilesystemContractCheckKind,
        /// Secret-free `proptest` generation failure description.
        reason: String,
    },
    /// Accepted form combination or at-declared-bound input was rejected by `call_filesystem` or direct `IFilesystemPort::invoke`.
    AcceptedInputRejected {
        /// Active contract check phase (`StagePlanAdmission` or `AtDeclaredBoundAcceptance`).
        check_kind: FilesystemContractCheckKind,
        /// Stage plan under execution.
        plan_params: FilesystemStagePlanParams,
        /// Uniquely owned move-only [`FilesystemError`] carried unchanged.
        error: Box<FilesystemError>,
    },
    /// Checked `u32::checked_add` overflowed a verified case counter.
    CaseCounterOverflow,
    /// Unaccepted closed form-descriptor variant succeeded through `call_filesystem` or direct `IFilesystemPort::invoke`.
    UnacceptedDescriptorAdmitted {
        /// Active contract check phase (`UnacceptedDescriptorRefusal`).
        check_kind: FilesystemContractCheckKind,
        /// Stage plan under execution.
        plan_params: FilesystemStagePlanParams,
    },
    /// Just-outside-declared-bound input succeeded through `call_filesystem` or direct `IFilesystemPort::invoke`.
    OutsideBoundInputAdmitted {
        /// Active contract check phase (`OutsideDeclaredBoundRefusal`).
        check_kind: FilesystemContractCheckKind,
        /// Stage plan under execution.
        plan_params: FilesystemStagePlanParams,
    },
    /// Malformed canonical product encoding or cross-slot mismatched decoded value succeeded through `call_filesystem` or direct `IFilesystemPort::invoke`.
    MalformedEncodingAdmitted {
        /// Active contract check phase (`MalformedProductValueRefusal`).
        check_kind: FilesystemContractCheckKind,
        /// Stage plan under execution.
        plan_params: FilesystemStagePlanParams,
    },
    /// Refusal returned a disposition other than [`FilesystemDisposition::ValueRefusal`].
    WrongFailureDisposition {
        /// Active contract check phase.
        check_kind: FilesystemContractCheckKind,
        /// Expected failure disposition (`FilesystemDisposition::ValueRefusal`).
        expected: FilesystemDisposition,
        /// Actual failure disposition returned.
        actual: FilesystemDisposition,
    },
    /// Refusal omitted unconsumed single-use or custody-secret wrappers (or fabricated wrappers when none were supplied).
    MissingSingleUseRecovery {
        /// Active contract check phase (`SingleUseInputMoveRecovery` or originating refusal check).
        check_kind: FilesystemContractCheckKind,
        /// Stage plan under execution.
        plan_params: FilesystemStagePlanParams,
    },
}

/// Two-arm return alias for [`super::run_filesystem_consumer_contract`].
pub type FilesystemConsumerContractReturn =
    Result<FilesystemConsumerContractSuccessReturn, FilesystemConsumerContractError>;

/// Heap-allocated sendable future returned by [`super::run_filesystem_consumer_contract`].
pub type FilesystemConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = FilesystemConsumerContractReturn> + Send + 'a>>;

/// Function-pointer alias for [`super::run_filesystem_consumer_contract`].
pub type RunFilesystemConsumerContractFn =
    for<'a, 'port> fn(
        &'a CallFilesystemDeps<'port>,
        FilesystemConsumerContractParams,
        FilesystemConsumerContractPayload,
    ) -> FilesystemConsumerContractFuture<'a>;

pub(super) type InternalProducerUnitReturn = Result<(), Box<FilesystemProducerContractError>>;
pub(super) type InternalProducerFreshSamplesReturn =
    Result<Vec<FilesystemFreshInput>, Box<FilesystemProducerContractError>>;
pub(super) type InternalProducerResumeSamplesReturn =
    Result<Vec<FilesystemResumeInput>, Box<FilesystemProducerContractError>>;

pub(super) type InternalConsumerUnitReturn = Result<(), Box<FilesystemConsumerContractError>>;
pub(super) type InternalConsumerCountReturn = Result<u32, Box<FilesystemConsumerContractError>>;
pub(super) type InternalConsumerFreshSamplesReturn =
    Result<Vec<FilesystemFreshInput>, Box<FilesystemConsumerContractError>>;
pub(super) type InternalConsumerSamplesReturn<T> =
    Result<Vec<T>, Box<FilesystemConsumerContractError>>;

/// Paired `call_filesystem` and direct `IFilesystemPort::invoke` refusal probe with expected pre-custody wrapper recovery.
pub(super) struct ConsumerRefusalProbe {
    pub(super) check_kind: FilesystemContractCheckKind,
    pub(super) probe_plan: FilesystemStagePlanParams,
    pub(super) reported_plan: FilesystemStagePlanParams,
    pub(super) call_payload: FilesystemPortCallPayload,
    pub(super) direct_payload: FilesystemPortCallPayload,
    pub(super) expected_call_recovery: Option<FilesystemRecoveredInputs>,
    pub(super) expected_direct_recovery: Option<FilesystemRecoveredInputs>,
}
