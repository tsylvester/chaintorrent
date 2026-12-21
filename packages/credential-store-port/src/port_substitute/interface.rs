//! Public interface facade re-exporting constants, closed identifiers, errors, substitute structs, port-contract traits, and direct return aliases for [`super`].

pub use super::interface_contract::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    CredentialStorePortContractReport, CredentialStorePortContractRunnerDeps,
    CredentialStorePortContractRunnerParams, CredentialStorePortContractRunnerPayload,
    CredentialStoreSubstituteSubjectFactory,
    CredentialStoreSubstituteSubjectFactoryConstructorParams, ICredentialStorePortContractClock,
    ICredentialStorePortContractSubjectFactory, PrepareCredentialStoreContractSubjectParams,
    PrepareCredentialStoreContractSubjectPayload, PreparedCredentialStoreContractSubject,
    SharedCredentialStorePortContractClock, SharedCredentialStorePortContractSubjectFactory,
};
pub use super::interface_identifiers_and_errors::{
    AdvanceCredentialStoreContractClockReturn, AdvanceCredentialStoreSubstituteClockReturn,
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractFn, CredentialStorePortContractFuture,
    CredentialStorePortContractReturn, CredentialStorePortSubstituteTryNewReturn,
    CredentialStoreSubstituteControlError, CredentialStoreSubstituteMemberError,
    CredentialStoreSubstituteSetupError, CredentialStoreSubstituteState,
    CredentialStoreSubstituteSubjectFactoryTryNewReturn,
    MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES, MAX_PORT_CONTRACT_SAMPLE_COUNT,
    MIN_PORT_CONTRACT_SAMPLE_COUNT, PrepareCredentialStoreContractSubjectReturn,
    SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES, SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
    SUBSTITUTE_KEYSTORE_STREAM_CUSTOMIZATION, SUBSTITUTE_KEYSTORE_TAG_CUSTOMIZATION,
    SUBSTITUTE_STAGE_FINGERPRINT_CUSTOMIZATION, ScopeCredentialStoreSubstituteReturn,
};
pub use super::interface_substitute::{
    AdvanceCredentialStoreSubstituteClockParams, AdvanceCredentialStoreSubstituteClockPayload,
    CredentialStorePortSubstitute, CredentialStorePortSubstituteConstructorParams,
    CredentialStoreSubstituteClockAdvanced, CredentialStoreSubstituteFromFactoryParams,
    CredentialStoreSubstituteSnapshot, CredentialStoreSubstituteStateTransitioned,
    InspectCredentialStoreSubstituteSnapshotParams,
    InspectCredentialStoreSubstituteSnapshotPayload, ScopeCredentialStoreSubstituteParams,
    ScopeCredentialStoreSubstitutePayload, TransitionCredentialStoreSubstituteStateParams,
    TransitionCredentialStoreSubstituteStatePayload,
};
