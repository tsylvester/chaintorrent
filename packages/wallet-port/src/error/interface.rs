//! Public interface surface for [`super`] re-exporting closed-set identifiers, refusal details, error envelopes, and parameter records.

pub use super::interface_error::{
    LiveWalletRefusalErrorParams, PostCustodyMemberWalletErrorParams,
    RecoverableMemberWalletErrorParams, ReplayedWalletFailureErrorParams,
    ValidatedWalletErrorCause, ValidatedWalletErrorParams, WalletError, WalletErrorCause,
    WalletErrorConstructorParams, WalletErrorInvariantError,
    WalletErrorInvariantErrorConstructorParams, WalletErrorParts, WalletErrorTryNewReturn,
    WalletErrorValidationReason, WalletMemberSourceRef, WalletOpaqueMemberError,
    WalletStdErrorSource,
};
pub use super::interface_identifiers::{
    PostCustodyWalletDisposition, PostCustodyWalletDispositionAdmissionReturn,
    RecoverableWalletDisposition, RecoverableWalletDispositionAdmissionReturn,
    ReplayedWalletDisposition, ReplayedWalletDispositionAdmissionReturn, WalletDisposition,
    WalletDispositionAdmissionReturn, WalletDispositionNarrowing, WalletErrorDomain,
    WalletErrorDomainAdmissionReturn, WalletFailedCapability,
    WalletFailedCapabilityAdmissionReturn, WalletRecoveryAction,
    WalletRecoveryActionAdmissionReturn,
};
pub use super::interface_refusal::{
    LiveWalletRefusalDetail, WalletAccessScopeRefusal, WalletCompositionContractRefusal,
    WalletRefusalDetail, WalletRefusalDetailNarrowing, WalletRefusedSlot,
    WalletSecretIsolationRefusal,
};
