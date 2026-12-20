//! Public interface surface, constants, closed identifiers, traits, parameter/response structs, errors, and named two-arm return aliases for [`super`].

pub use super::interface_contract::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    IIdempotencyStorePortContractClock, IIdempotencyStorePortContractSubjectFactory,
    IdempotencyStorePortContractReport, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerParams, IdempotencyStorePortContractRunnerPayload,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, PreparePortContractSubjectParams,
    PreparePortContractSubjectPayload, PreparedPortContractSubject,
    RunIdempotencyStorePortContractFn, SharedIdempotencyStorePortContractClock,
    SharedIdempotencyStorePortContractSubjectFactory,
};
pub use super::interface_identifiers_and_errors::{
    AdvancePortContractClockReturn, AdvanceSubstituteClockReturn,
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractRunnerReturn,
    IdempotencyStorePortContractViolation, IdempotencyStorePortSubstituteTryNewReturn,
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteMemberError,
    IdempotencyStoreSubstituteSetupError, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactoryTryNewReturn, PreparePortContractSubjectReturn,
    SUBSTITUTE_AT_REST_AUTH_TAG_BYTES, SUBSTITUTE_AT_REST_STREAM_CUSTOMIZATION,
    SUBSTITUTE_AT_REST_TAG_CUSTOMIZATION, SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
    SUBSTITUTE_CUSTODY_DIGEST_CUSTOMIZATION, ScopeSubstituteNamespaceReturn,
    UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
};
pub use super::interface_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStoreSubstituteSnapshot,
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
    ScopeSubstituteNamespaceParams, ScopeSubstituteNamespacePayload, SubstituteClockAdvanced,
    SubstituteFromFactoryParams, SubstituteStateTransitioned, TransitionSubstituteStateParams,
    TransitionSubstituteStatePayload,
};
