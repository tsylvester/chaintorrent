//! Public interface surface for [`super`] assembling constants, closed-set identifiers, substitute state/config structs, port-contract runner types, errors, and named aliases.

pub use super::interface_contract::{
    PlatformPathsPortContractDeps, PlatformPathsPortContractFn, PlatformPathsPortContractFuture,
    PlatformPathsPortContractParams, PlatformPathsPortContractPayload,
    PlatformPathsPortContractReport, PlatformPathsPortContractReturn,
    PlatformPathsPortContractViolation,
};
pub use super::interface_identifiers::{
    MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES, MAX_SUBSTITUTE_RECORDED_CALLS,
    PlatformPathsOuterRefusalScenario, PlatformPathsOuterRefusalScenarioAdmissionReturn,
    PlatformPathsPortContractStage, PlatformPathsPortContractStageAdmissionReturn,
    PlatformPathsPortVerificationMode, PlatformPathsPortVerificationModeAdmissionReturn,
    PlatformPathsSubstituteDomain, PlatformPathsSubstituteDomainAdmissionReturn,
    PlatformPathsSubstituteError, PlatformPathsSubstituteLayoutProfile,
    PlatformPathsSubstituteLayoutProfileAdmissionReturn, PlatformPathsSubstituteLayoutSelection,
    PlatformPathsSubstituteMemberError, PlatformPathsSubstituteServiceState,
    PosixSubstituteLayoutKind, PosixSubstituteLayoutKindAdmissionReturn,
    SUBSTITUTE_COMPACT_SLUG_FNV_OFFSET_BASIS, SUBSTITUTE_COMPACT_SLUG_FNV_PRIME,
    WindowsSubstituteLayoutKind, WindowsSubstituteLayoutKindAdmissionReturn,
};
pub use super::interface_substitute::{
    PlatformPathsOuterRefusalFixtureMap, PlatformPathsPortSubstitute,
    PlatformPathsPortSubstituteConstructorParams, PlatformPathsPortSubstituteReturn,
    PlatformPathsRepointedRootOverrideMap, PlatformPathsSubstituteCallRecord,
    PlatformPathsSubstituteStateSnapshot, SetRepointedStoreRootsParams,
    SetRepointedStoreRootsReturn, SubstituteContractDepsParams, SubstituteContractDepsReturn,
    ValidatedPlatformPathsPortSubstituteParams,
};
