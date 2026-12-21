//! Public interface surface, constants, closed identifiers, traits, parameter/response/record/snapshot structs, errors, and named two-arm return and future aliases for [`super`].

pub use super::interface_contract::{
    IOperatorEscalationPortContractController, IOperatorEscalationPortContractSubjectFactory,
    OperatorEscalationPortContractReport, OperatorEscalationPortContractRunnerDeps,
    OperatorEscalationPortContractRunnerParams, OperatorEscalationPortContractRunnerPayload,
    OperatorEscalationSubstituteSubjectFactory,
    OperatorEscalationSubstituteSubjectFactoryConstructorParams,
    PrepareEscalationPortContractSubjectParams, PrepareEscalationPortContractSubjectPayload,
    PreparedEscalationPortContractSubject, RunOperatorEscalationPortContractFn,
    SharedOperatorEscalationPortContractController,
    SharedOperatorEscalationPortContractSubjectFactory,
};
pub use super::interface_identifiers_and_errors::{
    AdvanceEscalationSubstituteClockReturn, AdvanceSubjectClockReturn,
    DEFAULT_PORT_CONTRACT_SAMPLES_PER_FORM, DEFAULT_SUBSTITUTE_DIGEST_SECRET_BYTES,
    DEFAULT_SUBSTITUTE_LEASE_DURATION_MILLIS, DEFAULT_SUBSTITUTE_RETENTION_DURATION_MILLIS,
    MAX_PORT_CONTRACT_SAMPLES_PER_FORM, MIN_PORT_CONTRACT_SAMPLES_PER_FORM,
    OperatorEscalationPortContractCheck, OperatorEscalationPortContractFaultCoverage,
    OperatorEscalationPortContractFuture, OperatorEscalationPortContractReturn,
    OperatorEscalationPortContractViolation, OperatorEscalationPortSubstituteTryNewReturn,
    OperatorEscalationSubstituteControlError, OperatorEscalationSubstituteMemberError,
    OperatorEscalationSubstituteSetupError, OperatorEscalationSubstituteState,
    OperatorEscalationSubstituteSubjectFactoryTryNewReturn,
    PrepareEscalationPortContractSubjectFuture, PrepareEscalationPortContractSubjectReturn,
    TransitionSubjectStateReturn,
};
pub use super::interface_substitute::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    EscalationSubstituteClockAdvanced, EscalationSubstituteFromFactoryParams,
    EscalationSubstituteStateTransitioned, InspectEscalationSubstituteParams,
    InspectEscalationSubstitutePayload, OperatorEscalationPortSubstitute,
    OperatorEscalationPortSubstituteConstructorParams, OperatorEscalationSubstituteSnapshot,
    RecordedEscalatedIncident, TransitionEscalationSubstituteStateParams,
    TransitionEscalationSubstituteStatePayload,
};
