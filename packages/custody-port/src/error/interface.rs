//! Public constants, re-exported interface types, and named two-arm return aliases for [`super`].

pub use super::interface_error::{
    CustodyError, CustodyErrorConstructorParams, CustodyErrorInfallibleParams, CustodyErrorParts,
    CustodyErrorSpec, CustodyUnconsumedInputParts, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsConstructorParams, CustodyUnconsumedInputsInfallibleParams,
    CustodyUnconsumedSlotSet,
};
pub use super::interface_identifiers::{
    CustodyDisposition, CustodyDispositionNarrowing, CustodyErrorConstructionError,
    CustodyErrorDomain, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetailKind,
    CustodyRefusedSlot, MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS, MAX_UNCONSUMED_SECRET_WRAPPERS,
    MAX_UNCONSUMED_SINGLE_USE_WRAPPERS, OpaqueMemberError, PostCustodyDisposition,
    PreCustodyDisposition,
};
pub use super::interface_refusal::{
    CustodyCause, CustodyRefusalDetail, CustodyRefusalDetailNarrowing, PreCustodyRefusalDetail,
    ReplayOrClaimRefusalDetail, UpgradeIdentityComparison,
};

pub(super) use super::interface_error::CustodyErrorInner;

pub(super) type InternalAdmissionReturn<T> = Result<T, CustodyErrorConstructionError>;

pub(super) type IdentifierNameOfFn<T> = fn(T) -> &'static str;

pub(super) type IdentifierWireCodeOfFn<T> = fn(T) -> u8;

#[cfg(test)]
pub(super) type IdentifierNameAdmissionFn<T> = fn(&str) -> InternalAdmissionReturn<T>;

#[cfg(test)]
pub(super) type IdentifierWireAdmissionFn<T> = fn(u8) -> InternalAdmissionReturn<T>;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ExpectedWireIdentifierSpec {
    pub(super) name: &'static str,
    pub(super) wire_code: u8,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct EvaluatedRefusalDetailOutcome {
    pub(super) detail: CustodyRefusalDetail,
    pub(super) kind: CustodyRefusalDetailKind,
    pub(super) capability: CustodyFailedCapability,
    pub(super) recovery_action: CustodyRecoveryAction,
    pub(super) cause_capability: CustodyFailedCapability,
    pub(super) cause_recovery_action: CustodyRecoveryAction,
    pub(super) rendered: String,
    pub(super) is_replay: bool,
    pub(super) widened: CustodyRefusalDetail,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct EvaluatedRefusalDowncastOutcome {
    pub(super) is_declaration: bool,
    pub(super) member_source_is_none: bool,
    pub(super) downcast_sample: Option<super::mock::SampleCustodyMemberError>,
    pub(super) std_source_is_none: bool,
    pub(super) declaration_source: Option<crate::declaration::CustodyDeclarationError>,
}

/// Two-arm boundary admission outcome for [`CustodyErrorDomain`].
pub type CustodyErrorDomainAdmissionReturn =
    Result<CustodyErrorDomain, CustodyErrorConstructionError>;

/// Two-arm boundary admission outcome for [`CustodyDisposition`].
pub type CustodyDispositionAdmissionReturn =
    Result<CustodyDisposition, CustodyErrorConstructionError>;

/// Two-arm boundary admission outcome for [`PreCustodyDisposition`].
pub type PreCustodyDispositionAdmissionReturn =
    Result<PreCustodyDisposition, CustodyErrorConstructionError>;

/// Two-arm boundary admission outcome for [`PostCustodyDisposition`].
pub type PostCustodyDispositionAdmissionReturn =
    Result<PostCustodyDisposition, CustodyErrorConstructionError>;

/// Two-arm boundary admission outcome for [`CustodyFailedCapability`].
pub type CustodyFailedCapabilityAdmissionReturn =
    Result<CustodyFailedCapability, CustodyErrorConstructionError>;

/// Two-arm boundary admission outcome for [`CustodyRecoveryAction`].
pub type CustodyRecoveryActionAdmissionReturn =
    Result<CustodyRecoveryAction, CustodyErrorConstructionError>;

/// Two-arm boundary admission outcome for [`CustodyRefusalDetailKind`].
pub type CustodyRefusalDetailKindAdmissionReturn =
    Result<CustodyRefusalDetailKind, CustodyErrorConstructionError>;

/// Two-arm boundary construction outcome for [`CustodyUnconsumedInputs::try_new`].
pub type CustodyUnconsumedInputsTryNewReturn =
    Result<CustodyUnconsumedInputs, CustodyErrorConstructionError>;

/// Two-arm boundary construction outcome for [`CustodyError::try_new`].
pub type CustodyErrorTryNewReturn = Result<CustodyError, CustodyErrorConstructionError>;
