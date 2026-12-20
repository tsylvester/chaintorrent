//! Move-only unconsumed-wrapper recovery container, infallible/fallible constructor parameters, decomposition structs, and pointer-sized thread-safe [`CustodyError`] for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::IssuanceSecretProduct;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProduct;

use crate::declaration::{CustodyIdentifier, CustodyOperationKind};

use super::interface_identifiers::{
    CustodyDisposition, CustodyFailedCapability, CustodyRecoveryAction, OpaqueMemberError,
    PostCustodyDisposition, PreCustodyDisposition,
};
use super::interface_refusal::{CustodyCause, PreCustodyRefusalDetail, ReplayOrClaimRefusalDetail};

/// Typed closed slot-set sum whose cardinalities statically satisfy every `MAX_UNCONSUMED_*` ceiling for infallible [`CustodyUnconsumedInputs::new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodyUnconsumedSlotSet {
    /// Zero unconsumed wrappers.
    Empty,
    /// `Root` authority and derivation secret wrappers (`<= 4 <= MAX_UNCONSUMED_SECRET_WRAPPERS`).
    HolderAndAuthoritySecrets {
        /// Optional unconsumed `holder_seed` [`SecretWrapper`].
        holder_seed: Option<SecretWrapper>,
        /// Optional unconsumed root identity signing [`SecretWrapper`].
        signing_secret: Option<SecretWrapper>,
        /// Optional unconsumed Day-1 `ML-DSA-87` PQ anchor [`SecretWrapper`].
        pq_anchor_secret: Option<SecretWrapper>,
        /// Optional unconsumed deterministic publisher derivation seed [`SecretWrapper`].
        publisher_seed: Option<SecretWrapper>,
    },
    /// Per-device signing key and `1..=5` recipient envelope secret products (`<= MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS`).
    DeviceAndEnvelopeSecrets {
        /// Optional unconsumed per-device `ML-DSA-87` signer [`SecretWrapper`].
        device_signing_secret: Option<SecretWrapper>,
        /// Primary unconsumed recipient [`EnvelopeSecretKeyProduct`].
        primary_envelope_secret: EnvelopeSecretKeyProduct,
        /// Up to four additional unconsumed recipient [`EnvelopeSecretKeyProduct`] instances.
        additional_envelope_secrets: [Option<EnvelopeSecretKeyProduct>; 4],
    },
    /// Single-use `R_Z`-erased [`IssuanceSecretProduct`] and optional accompanying [`SingleUseWrapper`].
    ErasedRzIssuance {
        /// Unconsumed single-use `R_Z`-erased [`IssuanceSecretProduct`].
        issuance_secret: IssuanceSecretProduct,
        /// Optional accompanying unconsumed [`SingleUseWrapper`].
        accompanying_single_use: Option<SingleUseWrapper>,
    },
    /// One or two unconsumed [`SingleUseWrapper`] instances (`<= MAX_UNCONSUMED_SINGLE_USE_WRAPPERS`).
    SingleUseOnly {
        /// Primary unconsumed [`SingleUseWrapper`].
        primary_single_use: SingleUseWrapper,
        /// Optional accompanying unconsumed [`SingleUseWrapper`].
        accompanying_single_use: Option<SingleUseWrapper>,
    },
}

/// Infallible constructor parameter object for [`CustodyUnconsumedInputs::new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyUnconsumedInputsInfallibleParams {
    /// Typed closed slot-set sum statically bounded within `MAX_UNCONSUMED_*` ceilings.
    pub slots: CustodyUnconsumedSlotSet,
}

/// Fallible boundary constructor parameter object for [`CustodyUnconsumedInputs::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyUnconsumedInputsConstructorParams {
    /// Unconsumed [`SecretWrapper`] vector bounded to `<= MAX_UNCONSUMED_SECRET_WRAPPERS`.
    pub secrets: Vec<SecretWrapper>,
    /// Unconsumed [`EnvelopeSecretKeyProduct`] vector bounded to `<= MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS`.
    pub recipient_envelope_secrets: Vec<EnvelopeSecretKeyProduct>,
    /// Optional unconsumed single-use `R_Z`-erased [`IssuanceSecretProduct`].
    pub erased_rz_issuance_secret: Option<IssuanceSecretProduct>,
    /// Unconsumed [`SingleUseWrapper`] vector bounded to `<= MAX_UNCONSUMED_SINGLE_USE_WRAPPERS`.
    pub single_use_wrappers: Vec<SingleUseWrapper>,
}

/// Consuming decomposition returned by [`CustodyUnconsumedInputs::into_parts`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyUnconsumedInputParts {
    /// Moved unconsumed [`SecretWrapper`] instances.
    pub secrets: Vec<SecretWrapper>,
    /// Moved unconsumed [`EnvelopeSecretKeyProduct`] instances.
    pub recipient_envelope_secrets: Vec<EnvelopeSecretKeyProduct>,
    /// Moved optional unconsumed single-use `R_Z`-erased [`IssuanceSecretProduct`].
    pub erased_rz_issuance_secret: Option<IssuanceSecretProduct>,
    /// Moved unconsumed [`SingleUseWrapper`] instances.
    pub single_use_wrappers: Vec<SingleUseWrapper>,
}

/// Move-only (`!Clone`, `!Copy`) bounded container returning unconsumed secret and single-use wrappers on pre-custody refusals (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, CR-07, BRANCH-UNCONSUMED-INPUTS-NEW-INFALLIBLE, BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-INTO-PARTS, BRANCH-UNCONSUMED-INPUTS-DIAGNOSTICS-DESCRIPTOR-ONLY
/// // Contract: CustodyUnconsumedInputs::new moves wrappers into private bounded custody, formats only closed form descriptors in Debug and Display, and returns every wrapper intact via into_parts.
/// // Arrange: a 32-byte HolderSeed SecretWrapper containing marker ASCII bytes "SENSITIVE_HOLDER_SEED_0123456789".
/// // Act: construct CustodyUnconsumedInputs via new, format Debug and Display, inspect slices, and recover via into_parts.
/// // Assert: formatted diagnostics omit raw secret bytes while naming holder_seed, and into_parts returns the single SecretWrapper intact.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use custody_port::error::{
///     CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
/// };
///
/// // Arrange
/// let seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"SENSITIVE_HOLDER_SEED_0123456789".to_vec(),
/// })?;
///
/// // Act
/// let unconsumed = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
///     slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
///         holder_seed: Some(seed),
///         signing_secret: None,
///         pq_anchor_secret: None,
///         publisher_seed: None,
///     },
/// });
/// let rendered_debug = format!("{unconsumed:?}");
/// let rendered_display = format!("{unconsumed}");
/// let secret_count = unconsumed.secrets().len();
/// let is_empty = unconsumed.is_empty();
/// let has_single_use = unconsumed.has_single_use_material();
/// let parts = unconsumed.into_parts();
///
/// // Assert
/// assert!(!is_empty);
/// assert!(!has_single_use);
/// assert_eq!(secret_count, 1);
/// assert!(!rendered_debug.contains("SENSITIVE_HOLDER_SEED"));
/// assert!(!rendered_display.contains("SENSITIVE_HOLDER_SEED"));
/// assert!(rendered_display.contains("holder_seed:custody_protected:32B"));
/// assert_eq!(parts.secrets.len(), 1);
/// assert!(parts.recipient_envelope_secrets.is_empty());
/// assert!(parts.erased_rz_issuance_secret.is_none());
/// assert!(parts.single_use_wrappers.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CustodyUnconsumedInputs {
    pub(super) secrets: Vec<SecretWrapper>,
    pub(super) recipient_envelope_secrets: Vec<EnvelopeSecretKeyProduct>,
    pub(super) erased_rz_issuance_secret: Option<IssuanceSecretProduct>,
    pub(super) single_use_wrappers: Vec<SingleUseWrapper>,
}

/// Closed construction specification structurally enforcing pre-custody recovery and replay-without-wrappers invariants for infallible [`CustodyError::new`].
#[derive(Debug)]
pub enum CustodyErrorSpec {
    /// Pre-custody opaque member error carrying moved unconsumed inputs.
    PreCustodyMemberSource {
        /// Narrowed pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: PreCustodyDisposition,
        /// Closed custody capability that failed.
        failed_capability: CustodyFailedCapability,
        /// Safe bypass-free recovery action.
        recovery_action: CustodyRecoveryAction,
        /// Uniquely owned opaque member error source.
        source: OpaqueMemberError,
        /// Unconsumed secret and single-use wrappers returned by move.
        unconsumed_inputs: CustodyUnconsumedInputs,
    },
    /// Post-custody opaque member error structurally carrying zero unconsumed inputs.
    PostCustodyMemberSource {
        /// Narrowed post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: PostCustodyDisposition,
        /// Closed custody capability that failed.
        failed_capability: CustodyFailedCapability,
        /// Safe bypass-free recovery action.
        recovery_action: CustodyRecoveryAction,
        /// Uniquely owned opaque member error source.
        source: OpaqueMemberError,
    },
    /// Pre-custody family refusal detail carrying moved unconsumed inputs.
    PreCustodyRefusal {
        /// Narrowed pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: PreCustodyDisposition,
        /// Narrowed live family refusal detail.
        detail: PreCustodyRefusalDetail,
        /// Unconsumed secret and single-use wrappers returned by move.
        unconsumed_inputs: CustodyUnconsumedInputs,
    },
    /// Settled replay or already-claimed single-use refusal structurally carrying zero unconsumed inputs.
    ReplayOrClaimRefusal {
        /// Narrowed pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: PreCustodyDisposition,
        /// Narrowed replay or claim-once refusal detail.
        detail: ReplayOrClaimRefusalDetail,
    },
    /// Post-custody family refusal detail structurally carrying zero unconsumed inputs.
    PostCustodyRefusal {
        /// Narrowed post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: PostCustodyDisposition,
        /// Narrowed family refusal detail.
        detail: PreCustodyRefusalDetail,
    },
}

/// Infallible constructor parameter object for [`CustodyError::new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyErrorInfallibleParams {
    /// Optional [`CustodyIdentifier`] member associated with the failure.
    pub member_identifier: Option<CustodyIdentifier>,
    /// Optional [`CustodyOperationKind`] associated with the failure.
    pub operation_kind: Option<CustodyOperationKind>,
    /// Invariant-enforcing [`CustodyErrorSpec`].
    pub spec: CustodyErrorSpec,
}

/// Fallible boundary constructor parameter object for [`CustodyError::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: CustodyDisposition,
    /// Optional [`CustodyIdentifier`] member associated with the failure.
    pub member_identifier: Option<CustodyIdentifier>,
    /// Optional [`CustodyOperationKind`] associated with the failure.
    pub operation_kind: Option<CustodyOperationKind>,
    /// Closed opaque member-source or family refusal-detail cause.
    pub cause: CustodyCause,
    /// Unconsumed secret and single-use wrappers (must be empty on post-custody dispositions and replay/claim refusals).
    pub unconsumed_inputs: CustodyUnconsumedInputs,
}

/// Consuming decomposition returned by [`CustodyError::into_parts`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: CustodyDisposition,
    /// Optional [`CustodyIdentifier`] member associated with the failure.
    pub member_identifier: Option<CustodyIdentifier>,
    /// Optional [`CustodyOperationKind`] associated with the failure.
    pub operation_kind: Option<CustodyOperationKind>,
    /// Closed opaque member-source or family refusal-detail cause.
    pub cause: CustodyCause,
    /// Moved unconsumed secret and single-use wrappers.
    pub unconsumed_inputs: CustodyUnconsumedInputs,
}

pub(super) struct CustodyErrorInner {
    pub(super) disposition: CustodyDisposition,
    pub(super) member_identifier: Option<CustodyIdentifier>,
    pub(super) operation_kind: Option<CustodyOperationKind>,
    pub(super) cause: CustodyCause,
    pub(super) unconsumed_inputs: CustodyUnconsumedInputs,
}

/// Pointer-sized, uniquely owned, thread-safe (`Send + Sync + 'static`), move-only family error for `custody-port` (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-ERROR-NEW-PRE-CUSTODY-REFUSAL, BRANCH-ERROR-INSPECT-METADATA-AND-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-AND-PARTS, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-STD-SOURCE-NONE-ON-DATA-REFUSAL
/// // Contract: CustodyError::new boxes a pre-custody refusal with unconsumed wrappers, renders secret-free actionable Display/Debug, exposes None from std::error::Error::source on data-only refusals, and recovers all unconsumed wrappers by value.
/// // Arrange: a HolderSeed SecretWrapper and a PreCustodyRefusalDetail::RoleConfinementViolation targeting Reader HolderSeed provisioning.
/// // Act: construct CustodyError::new, inspect metadata and std::error::Error::source, render Display and Debug, and recover unconsumed wrappers via into_unconsumed_inputs.
/// // Assert: disposition, capability, recovery action, and refusal kind match, source() is None, formatted text omits raw secret bytes, and the unconsumed SecretWrapper returns intact.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use custody_port::declaration::{
///     CustodyDerivationBranch, CustodyIdentifier, CustodyOperationKind, CustodyRecordKind,
///     DeviceRole,
/// };
/// use custody_port::error::{
///     CustodyDisposition, CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec,
///     CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetailKind,
///     CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
///     PreCustodyDisposition, PreCustodyRefusalDetail,
/// };
///
/// // Arrange
/// let seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"TOP_SECRET_CUSTODY_HOLDER_SEED!!".to_vec(),
/// })?;
/// let unconsumed = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
///     slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
///         holder_seed: Some(seed),
///         signing_secret: None,
///         pq_anchor_secret: None,
///         publisher_seed: None,
///     },
/// });
///
/// // Act
/// let error = CustodyError::new(CustodyErrorInfallibleParams {
///     member_identifier: Some(CustodyIdentifier::Keyring),
///     operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
///     spec: CustodyErrorSpec::PreCustodyRefusal {
///         disposition: PreCustodyDisposition::ValueRefusal,
///         detail: PreCustodyRefusalDetail::RoleConfinementViolation {
///             actual_role: DeviceRole::Reader,
///             operation_kind: CustodyOperationKind::ProvisionRootAuthority,
///             record_kind: Some(CustodyRecordKind::HolderSeed),
///             derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
///         },
///         unconsumed_inputs: unconsumed,
///     },
/// });
/// let rendered_display = error.to_string();
/// let rendered_debug = format!("{error:?}");
/// let has_source = error.source().is_some();
/// let disposition = error.disposition();
/// let capability = error.failed_capability();
/// let recovery = error.recovery_action();
/// let detail_kind = error.refusal_detail_kind();
/// let recovered = error.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(std::mem::size_of::<CustodyError>(), std::mem::size_of::<usize>());
/// assert_eq!(disposition, CustodyDisposition::ValueRefusal);
/// assert_eq!(capability, CustodyFailedCapability::RoleAndSecretConfinement);
/// assert_eq!(recovery, CustodyRecoveryAction::CorrectInputFormOrSelection);
/// assert_eq!(detail_kind, Some(CustodyRefusalDetailKind::RoleConfinementViolation));
/// assert!(!has_source);
/// assert!(!rendered_display.contains("TOP_SECRET_CUSTODY_HOLDER_SEED"));
/// assert!(!rendered_debug.contains("TOP_SECRET_CUSTODY_HOLDER_SEED"));
/// assert!(rendered_display.contains("correct_input_form_or_selection"));
/// assert_eq!(recovered.secrets().len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CustodyError {
    pub(super) inner: Box<CustodyErrorInner>,
}
