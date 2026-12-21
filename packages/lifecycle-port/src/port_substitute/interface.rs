//! Public interface surface, constants, closed identifiers, substitute and harness traits, parameter/response structs, errors, and named two-arm return aliases for [`super`].

pub use super::interface_contract::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    AdvanceLifecycleContractClockReturn, ApplyLifecycleContractFaultParams,
    ApplyLifecycleContractFaultPayload, ApplyLifecycleContractFaultReturn,
    ILifecyclePortContractClock, ILifecyclePortContractFaultInjector,
    ILifecyclePortContractSubjectFactory, LifecycleContractFaultApplied, LifecyclePortContractDeps,
    LifecyclePortContractFn, LifecyclePortContractFuture, LifecyclePortContractParams,
    LifecyclePortContractPayload, LifecyclePortContractReport, LifecycleSubstituteSubjectFactory,
    LifecycleSubstituteSubjectFactoryConstructorParams, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, PrepareLifecycleContractSubjectReturn,
    PreparedLifecyclePortContractSubject, SharedLifecyclePortContractClock,
    SharedLifecyclePortContractFaultInjector, SharedLifecyclePortContractSubjectFactory,
};
pub use super::interface_errors::{
    AdvanceLifecycleSubstituteClockReturn, LifecyclePortContractError, LifecyclePortContractReturn,
    LifecyclePortSubstituteTryNewReturn, LifecycleSubstituteControlError,
    LifecycleSubstituteInstanceIdTryNewReturn, LifecycleSubstituteMemberError,
    LifecycleSubstituteSetupError, LifecycleSubstituteSubjectFactoryTryNewReturn,
    SeedLifecycleLockStateReturn, SeedLifecycleServiceStateReturn,
    SpawnLifecyclePeerInstanceReturn,
};
pub use super::interface_identifiers_and_errors::{
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, DEFAULT_LIFECYCLE_SUBSTITUTE_NAMESPACE,
    LIFECYCLE_SUBSTITUTE_DEDUP_PREFIX, LifecycleHostUnitKey, LifecyclePortContractCheck,
    LifecyclePortContractFaultMode, LifecycleSimulatedLockEntry, LifecycleSimulatedServiceEntry,
    LifecycleSubstituteInstanceId, LifecycleSubstituteInstanceIdConstructorParams,
    LifecycleSubstituteInstanceIdFromNonZeroParams, LifecycleSubstituteSnapshot,
    LifecycleSubstituteState,
};
pub use super::interface_substitute::{
    AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
    InspectLifecycleSubstituteSnapshotParams, InspectLifecycleSubstituteSnapshotPayload,
    LifecycleLockStateSeeded, LifecyclePortSubstitute, LifecyclePortSubstituteConstructorParams,
    LifecycleServiceStateSeeded, LifecycleSubstituteClockAdvanced,
    LifecycleSubstituteFromFactoryParams, LifecycleSubstituteStateTransitioned,
    SeedLifecycleLockStateParams, SeedLifecycleLockStatePayload, SeedLifecycleServiceStateParams,
    SeedLifecycleServiceStatePayload, SpawnLifecyclePeerInstanceParams,
    SpawnLifecyclePeerInstancePayload, TransitionLifecycleSubstituteStateParams,
    TransitionLifecycleSubstituteStatePayload,
};
