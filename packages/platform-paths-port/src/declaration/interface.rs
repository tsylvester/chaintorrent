//! Public interface surface for [`super`] assembling closed identifiers, bounded form descriptors, plan parameters, call bounds, member declaration, return aliases, and error types.

pub use super::interface_descriptors::{
    HostTargetFormDescriptor, HostTargetSpec, OutputFieldInheritance, OutputFieldInheritanceParams,
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsCallBoundsReturn, PlatformPathsDeclarationError, PlatformPathsInputForms,
    PlatformPathsMemberDeclaration, PlatformPathsMemberDeclarationConstructorParams,
    PlatformPathsMemberDeclarationReturn, PlatformPathsOutputForms,
    PlatformPathsOutputFormsConstructorParams, PlatformPathsOutputFormsReturn,
    PlatformPathsPlanParameters, PlatformPathsPlanParametersConstructorParams,
    PlatformPathsPlanParametersReturn, StoreRootFormDescriptor, StoreRootFormDescriptorParams,
    StoreRootPathByteLimit, StoreRootPathByteLimitConstructorParams, StoreRootPathByteLimitReturn,
    StoreRootSlotSpec, StoreRootSlotSpecConstructorParams, StoreRootSlotSpecReturn,
    UniformOutputFormsParams, ValidatedPlatformPathsMemberDeclarationParams,
    ValidatedStoreRootSlotSpecParams,
};
pub use super::interface_identifiers::{
    HostArchitectureIdentifier, HostArchitectureIdentifierAdmissionReturn,
    MAX_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MILLIS,
    MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS, MIN_RETRY_BACKOFF_MILLIS,
    MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PathSyntaxKindAdmissionReturn,
    PlatformPathsDeclarationDomain, PlatformPathsDeclarationDomainAdmissionReturn,
    PlatformPathsIdentifier, PlatformPathsIdentifierAdmissionReturn,
    PlatformPathsInheritedProperty, PlatformPathsInheritedPropertyAdmissionReturn,
    PlatformPathsInputSlot, PlatformPathsInputSlotAdmissionReturn,
    PlatformPathsIrreversibilityMode, PlatformPathsIrreversibilityModeAdmissionReturn,
    PlatformPathsSlot, PlatformPathsSlotRelation, PlatformPathsSlotRelationAdmissionReturn,
    PlatformPathsTransientFailureClass, PlatformPathsTransientFailureClassAdmissionReturn,
    PrincipalPermissionScope, PrincipalPermissionScopeAdmissionReturn, ST02_STORE_ROOT_COUNT,
    StoreRootKind, StoreRootKindAdmissionReturn, StoreRootPersistenceClass,
    StoreRootPersistenceClassAdmissionReturn, StoreRootRelocationMode,
    StoreRootRelocationModeAdmissionReturn,
};
