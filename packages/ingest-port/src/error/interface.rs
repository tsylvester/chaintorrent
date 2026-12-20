//! Public interface re-export module for [`super`].

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_error::SyntheticIngestMemberError;
pub use super::interface_error::{
    DecomposedIngestError, IngestError, IngestErrorCauseInput, IngestErrorCauseRef,
    IngestErrorConstructionError, IngestErrorConstructorParams, IngestErrorTryNewReturn,
    IngestErrorValidationError, NonRecoverableRefusalIngestErrorParams,
    PostCustodyMemberIngestErrorParams, PreEffectMemberIngestErrorParams,
    RecoverableRefusalIngestErrorParams,
};
pub use super::interface_identifiers::{
    IngestBoundarySlot, IngestDisposition, IngestDispositionAdmissionReturn,
    IngestDispositionNarrowing, IngestErrorDomain, IngestErrorDomainAdmissionReturn,
    IngestFailedCapability, IngestFailedCapabilityAdmissionReturn, IngestRecoveryAction,
    IngestRecoveryActionAdmissionReturn, PostCustodyIngestDisposition, PreEffectIngestDisposition,
};
pub use super::interface_refusal::{
    IngestRefusalDetail, IngestRefusalDetailNarrowing, NonRecoverableIngestRefusalDetail,
    RecoverableIngestRefusalDetail,
};
