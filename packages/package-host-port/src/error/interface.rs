//! Public interface re-export module for [`super`].

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_error::SamplePackageHostMemberError;
pub use super::interface_error::{
    PackageHostError, PackageHostErrorCause, PackageHostErrorCauseRef,
    PackageHostErrorConstructorParams, PackageHostErrorParts, PostCustodyMemberErrorParams,
    PreEffectMemberErrorParams, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};
pub use super::interface_identifiers::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostDispositionNarrowing,
    PackageHostSlot, PackumentSynthesisFailureReason, PostCustodyPackageHostDisposition,
    PreEffectPackageHostDisposition,
};
pub use super::interface_refusal::{
    PackageHostRefusalDetail, PackageHostRefusalDetailNarrowing, PreEffectPackageHostRefusalDetail,
};
