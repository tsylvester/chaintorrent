//! Public interface surface, constants, closed identifiers, traits, parameter/response structs, errors, and named two-arm return aliases for [`super`].

pub use super::interface_contract::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload, CasPortContractReport,
    CasPortContractRunnerDeps, CasPortContractRunnerParams, CasPortContractRunnerPayload,
    CasSubstituteSubjectFactory, CasSubstituteSubjectFactoryConstructorParams,
    ICasPortContractClock, ICasPortContractSubjectFactory, PrepareCasPortContractSubjectParams,
    PrepareCasPortContractSubjectPayload, PreparedCasPortContractSubject, RunCasPortContractFn,
    SharedCasPortContractClock, SharedCasPortContractSubjectFactory,
};
pub use super::interface_identifiers_and_errors::{
    AdvanceCasContractClockReturn, AdvanceCasSubstituteClockReturn,
    CAS_PORT_CONTRACT_STORE_NAMESPACE, CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
    CAS_SUBSTITUTE_FINGERPRINT_CONTEXT, CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES, CasPortContractCheck,
    CasPortContractHarnessError, CasPortContractInvariant, CasPortContractRunnerReturn,
    CasPortContractSubjectScenario, CasPortContractViolation, CasPortSubstituteTryNewReturn,
    CasSubstituteControlError, CasSubstituteMemberError, CasSubstituteSetupError,
    CasSubstituteState, CasSubstituteSubjectFactoryTryNewReturn, ConfigureCasSubstituteLeaseReturn,
    PrepareCasPortContractSubjectReturn,
};
pub use super::interface_substitute::{
    AdvanceCasSubstituteClockParams, AdvanceCasSubstituteClockPayload, CasPortSubstitute,
    CasPortSubstituteConstructorParams, CasPortSubstituteSnapshot, CasSubstituteClockAdvanced,
    CasSubstituteFromFactoryParams, CasSubstituteLeaseConfigured, CasSubstituteStateTransitioned,
    ConfigureCasSubstituteLeaseParams, ConfigureCasSubstituteLeasePayload,
    InspectCasSubstituteSnapshotParams, InspectCasSubstituteSnapshotPayload,
    TransitionCasSubstituteStateParams, TransitionCasSubstituteStatePayload,
};
