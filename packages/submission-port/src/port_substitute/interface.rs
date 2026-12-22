//! Public interface surface, constants, closed identifiers, traits, parameter/response structs, errors, and named two-arm return aliases for [`super`].

pub use super::interface_contract::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractConfirmationParams, AdvancePortContractConfirmationPayload,
    ISubmissionPortContractDriver, ISubmissionPortContractSubjectFactory, PortContractClockFuture,
    PortContractClockReturn, PortContractConfirmationFuture, PortContractConfirmationReturn,
    PrepareSubmissionContractSubjectParams, PrepareSubmissionContractSubjectPayload,
    PrepareSubmissionContractSubjectReturn, PreparedSubmissionPortContractSubject,
    RunSubmissionPortContractFn, SharedSubmissionPortContractDriver,
    SharedSubmissionPortContractSubjectFactory, SubmissionPortContractReport,
    SubmissionPortContractRunnerDeps, SubmissionPortContractRunnerFuture,
    SubmissionPortContractRunnerParams, SubmissionPortContractRunnerPayload,
    SubmissionSubstituteSubjectFactory, SubmissionSubstituteSubjectFactoryConstructorParams,
};
pub use super::interface_identifiers_and_errors::{
    AdvanceConfirmationTierReturn, AdvanceSubmissionClockReturn, MAX_PORT_CONTRACT_CASES,
    MIN_PORT_CONTRACT_CASES, PORT_CONTRACT_STORE_WRAPPING_KEY_BYTES, RecordObservedRefusalReturn,
    SUBSTITUTE_TX_ID_DIGEST_KEY, SetSponsorBudgetReturn, SubmissionConfirmationMode,
    SubmissionConfirmationModeAdmissionReturn, SubmissionPortContractCheck,
    SubmissionPortContractCheckAdmissionReturn, SubmissionPortContractRunnerReturn,
    SubmissionPortContractViolation, SubmissionPortSubstituteTryNewReturn,
    SubmissionSubstituteControlError, SubmissionSubstituteDomain,
    SubmissionSubstituteDomainAdmissionReturn, SubmissionSubstituteMemberError,
    SubmissionSubstituteSetupError, SubmissionSubstituteState,
    SubmissionSubstituteStateAdmissionReturn, SubmissionSubstituteSubjectFactoryTryNewReturn,
};
pub use super::interface_substitute::{
    AdvanceConfirmationTierParams, AdvanceConfirmationTierPayload, AdvanceSubmissionClockParams,
    AdvanceSubmissionClockPayload, ConfirmationTierAdvanced, InspectSubmissionSnapshotParams,
    InspectSubmissionSnapshotPayload, ObservedRefusalRecorded, RecordObservedRefusalParams,
    RecordObservedRefusalPayload, SetSponsorBudgetParams, SetSponsorBudgetPayload,
    SponsorBudgetUpdated, SubmissionClockAdvanced, SubmissionPortSubstitute,
    SubmissionPortSubstituteConstructorParams, SubmissionPortSubstituteSnapshot,
    SubmissionStateTransitioned, TransitionSubmissionStateParams, TransitionSubmissionStatePayload,
};
