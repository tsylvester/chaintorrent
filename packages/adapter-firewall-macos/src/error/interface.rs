//! Public closed error domains, macOS backend-surface and failure-kind identifiers, local and inner-family cause unions, move-only [`MacosFirewallError`], and boundary construction error types for [`super`].

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallOperationKind, FirewallPresenceNonce, FirewallPrivilegeScope,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
};
use idempotency_store_port::error::IdempotencyStoreError;

/// Closed identifier naming every unit closed-set domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallErrorDomain {
    /// Error-domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// macOS firewall backend-surface identifier set (`"backend_surface"`, wire code `2_u8`).
    BackendSurface,
    /// macOS firewall failure-kind identifier set (`"failure_kind"`, wire code `3_u8`).
    FailureKind,
}

/// Two-arm boundary admission return type for [`MacosFirewallErrorDomain`].
pub type MacosFirewallErrorDomainAdmissionReturn =
    Result<MacosFirewallErrorDomain, MacosFirewallErrorConstructionError>;

/// Closed identifier naming the failed macOS firewall or durable custody capability for `XA-04@v2` diagnostics without exposing OS handles or command paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallBackendSurface {
    /// macOS Application Firewall capability (`"application_firewall"`, wire code `1_u8`).
    ApplicationFirewall,
    /// macOS `pf` anchor rule capability (`"packet_filter_anchor"`, wire code `2_u8`).
    PacketFilterAnchor,
    /// Durable idempotency-store custody capability (`"idempotency_custody"`, wire code `3_u8`).
    IdempotencyCustody,
}

/// Two-arm boundary admission return type for [`MacosFirewallBackendSurface`].
pub type MacosFirewallBackendSurfaceAdmissionReturn =
    Result<MacosFirewallBackendSurface, MacosFirewallErrorConstructionError>;

/// Closed failure-kind classification covering every [`MacosFirewallCause`] variant without enumerating raw OS error types.
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: MacosFirewallFailureKind round-trips canonical snake-case names and nonzero wire codes and refuses unknown spellings and zero wire codes with MacosFirewallErrorDomain::FailureKind.
/// // Arrange: MacosFirewallFailureKind::ConsentDenied, unknown name "raw_errno", and reserved wire code 0_u8.
/// // Act: inspect name() and wire_code(), admit known name and code, and attempt admission of unknown name and zero code.
/// // Assert: ConsentDenied maps to "consent_denied" and 1_u8, known inputs round-trip cleanly, and unknown inputs fail with UnknownIdentifierName and UnknownWireCode for MacosFirewallErrorDomain::FailureKind.
/// use adapter_firewall_macos::error::{
///     MacosFirewallErrorConstructionError, MacosFirewallErrorDomain, MacosFirewallFailureKind,
/// };
///
/// // Arrange
/// let kind = MacosFirewallFailureKind::ConsentDenied;
///
/// // Act
/// let spelling = kind.name();
/// let code = kind.wire_code();
/// let by_name = MacosFirewallFailureKind::try_from_name(spelling)?;
/// let by_code = MacosFirewallFailureKind::try_from_wire_code(code)?;
/// let bad_name = MacosFirewallFailureKind::try_from_name("raw_errno");
/// let zero_code = MacosFirewallFailureKind::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(spelling, "consent_denied");
/// assert_eq!(code, 1_u8);
/// assert_eq!(by_name, MacosFirewallFailureKind::ConsentDenied);
/// assert_eq!(by_code, MacosFirewallFailureKind::ConsentDenied);
/// assert_eq!(
///     bad_name,
///     Err(MacosFirewallErrorConstructionError::UnknownIdentifierName {
///         domain: MacosFirewallErrorDomain::FailureKind,
///         unrecognized_name: "raw_errno".to_owned(),
///     })
/// );
/// assert_eq!(
///     zero_code,
///     Err(MacosFirewallErrorConstructionError::UnknownWireCode {
///         domain: MacosFirewallErrorDomain::FailureKind,
///         unrecognized_code: 0_u8,
///     })
/// );
/// # Ok::<(), MacosFirewallErrorConstructionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallFailureKind {
    /// Interactive macOS operator consent was denied prior to effect (`"consent_denied"`, wire code `1_u8`).
    ConsentDenied,
    /// Required macOS privilege scope was unavailable prior to effect (`"privilege_required"`, wire code `2_u8`).
    PrivilegeRequired,
    /// Configured macOS `pf` anchor or firewall surface was unavailable (`"anchor_unavailable"`, wire code `3_u8`).
    AnchorUnavailable,
    /// Conflicting macOS firewall rule state prevented clean application (`"rule_conflict"`, wire code `4_u8`).
    RuleConflict,
    /// Bounded macOS firewall operation exceeded its call deadline (`"call_deadline_elapsed"`, wire code `5_u8`).
    CallDeadlineElapsed,
    /// macOS firewall backend command rejected the requested operation (`"backend_command_rejected"`, wire code `6_u8`).
    BackendCommandRejected,
    /// Upstream `firewall-port/declaration` invariant or value refusal (`"declaration_violation"`, wire code `7_u8`).
    DeclarationViolation,
    /// Inner `idempotency-store-port/error` durable custody fault (`"idempotency_store_fault"`, wire code `8_u8`).
    IdempotencyStoreFault,
}

/// Two-arm boundary admission return type for [`MacosFirewallFailureKind`].
pub type MacosFirewallFailureKindAdmissionReturn =
    Result<MacosFirewallFailureKind, MacosFirewallErrorConstructionError>;

/// Narrowed macOS-local causes that can arise after custody transfer, excluding pre-effect-only `ConsentDenied` and `PrivilegeRequired` by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallPostCustodyCause {
    /// Configured macOS `pf` anchor or firewall surface was unavailable.
    AnchorUnavailable {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        os_status_code: Option<i32>,
    },
    /// Conflicting macOS firewall rule state was observed.
    RuleConflict {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
    },
    /// Bounded macOS firewall operation exceeded its call deadline.
    CallDeadlineElapsed {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        deadline_millis: u64,
    },
    /// macOS firewall backend command exited with a non-zero rejection status.
    BackendCommandRejected {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        exit_code: Option<i32>,
    },
}

/// All macOS-local firewall causes confined to `adapter-firewall-macos` over [`FirewallOperationKind`] and [`FirewallPrivilegeScope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallLocalCause {
    /// Interactive macOS operator consent was denied ahead of effect.
    ConsentDenied {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
    },
    /// Required macOS privilege scope was unavailable ahead of effect.
    PrivilegeRequired {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        required_scope: FirewallPrivilegeScope,
    },
    /// Configured macOS `pf` anchor or firewall surface was unavailable.
    AnchorUnavailable {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        os_status_code: Option<i32>,
    },
    /// Conflicting macOS firewall rule state was observed.
    RuleConflict {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
    },
    /// Bounded macOS firewall operation exceeded its call deadline.
    CallDeadlineElapsed {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        deadline_millis: u64,
    },
    /// macOS firewall backend command exited with a non-zero rejection status.
    BackendCommandRejected {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        exit_code: Option<i32>,
    },
}

/// Closed cause union combining all macOS-local causes with preserved upstream [`FirewallDeclarationError`] and inner [`IdempotencyStoreError`].
#[derive(Debug, PartialEq, Eq)]
pub enum MacosFirewallCause {
    /// Interactive macOS operator consent was denied ahead of effect.
    ConsentDenied {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
    },
    /// Required macOS privilege scope was unavailable ahead of effect.
    PrivilegeRequired {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        required_scope: FirewallPrivilegeScope,
    },
    /// Configured macOS `pf` anchor or firewall surface was unavailable.
    AnchorUnavailable {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        os_status_code: Option<i32>,
    },
    /// Conflicting macOS firewall rule state was observed.
    RuleConflict {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
    },
    /// Bounded macOS firewall operation exceeded its call deadline.
    CallDeadlineElapsed {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        deadline_millis: u64,
    },
    /// macOS firewall backend command exited with a non-zero rejection status.
    BackendCommandRejected {
        operation: FirewallOperationKind,
        surface: MacosFirewallBackendSurface,
        exit_code: Option<i32>,
    },
    /// Preserved upstream [`FirewallDeclarationError`] unchanged.
    DeclarationViolation(FirewallDeclarationError),
    /// Preserved inner [`IdempotencyStoreError`] unchanged behind uniquely owned `Box`.
    IdempotencyStoreFault(Box<IdempotencyStoreError>),
}

/// Private boxed storage keeping [`MacosFirewallError`] pointer-sized (`< 128` bytes).
pub(super) struct MacosFirewallErrorState {
    pub(super) disposition: FirewallDisposition,
    pub(super) cause: MacosFirewallCause,
    pub(super) unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Move-only, uniquely owned, pointer-sized thread-safe macOS firewall adapter error preserving inner errors unchanged and recovering unconsumed [`FirewallPresenceNonce`] values by move (`SI-19`, `ST-06`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-FROM-PRE-EFFECT-MACOS-FAULT, BRANCH-ERROR-INSPECT-MACOS-LOCAL, BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME, BRANCH-ERROR-INTO-FIREWALL-ERROR-PRE-EFFECT
/// // Contract: MacosFirewallError maintains pointer-sized stack storage, carries unconsumed FirewallPresenceNonce on pre-effect faults, and lifts cleanly into FirewallError preserving downcasting and by-value presence recovery.
/// // Arrange: a 32-byte FirewallPresenceNonce and a pre-effect ConsentDenied local cause on ApplicationFirewall.
/// // Act: inspect size_of::<MacosFirewallError>(), build via from_pre_effect_macos_fault, lift into FirewallError, downcast back to MacosFirewallError, and recover the unconsumed nonce.
/// // Assert: size_of equals size_of::<usize>() (< 128), platform is Macos, downcast_member_source recovers MacosFirewallError with ConsentDenied, and into_unconsumed_presence_nonce returns Some(nonce).
/// use adapter_firewall_macos::declaration::MACOS_FIREWALL_DECLARATION_IDENTIFIER;
/// use adapter_firewall_macos::error::{
///     MacosFirewallBackendSurface, MacosFirewallError, MacosFirewallFailureKind,
///     MacosFirewallLocalCause, MacosFirewallPreEffectFaultParams,
/// };
/// use firewall_port::declaration::{
///     FIREWALL_PRESENCE_NONCE_BYTES, FirewallDeclarationError, FirewallOperationKind,
///     FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
///     FirewallPresenceSlotFormDescriptor,
/// };
/// use firewall_port::error::{FirewallError, FirewallPreEffectDisposition};
///
/// // Arrange
/// let nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
///     slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     nonce_bytes: vec![0x3C_u8; FIREWALL_PRESENCE_NONCE_BYTES],
/// })?;
/// let macos_error = MacosFirewallError::from_pre_effect_macos_fault(
///     MacosFirewallPreEffectFaultParams {
///         disposition: FirewallPreEffectDisposition::ValueRefusal,
///         cause: MacosFirewallLocalCause::ConsentDenied {
///             operation: FirewallOperationKind::ApplyRule,
///             surface: MacosFirewallBackendSurface::ApplicationFirewall,
///         },
///         unconsumed_presence_nonce: Some(nonce),
///     },
/// );
///
/// // Act
/// let error_size = std::mem::size_of::<MacosFirewallError>();
/// let platform = macos_error.platform();
/// let family_error: FirewallError = macos_error.into_firewall_error();
/// let downcast_kind = family_error
///     .downcast_member_source::<MacosFirewallError>()
///     .map(MacosFirewallError::failure_kind);
/// let recovered = family_error.into_unconsumed_presence_nonce();
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert_eq!(platform, MACOS_FIREWALL_DECLARATION_IDENTIFIER);
/// assert_eq!(downcast_kind, Some(MacosFirewallFailureKind::ConsentDenied));
/// assert!(recovered.is_some());
/// # Ok::<(), FirewallDeclarationError>(())
/// ```
pub struct MacosFirewallError {
    pub(super) state: Box<MacosFirewallErrorState>,
}

/// Fallible boundary constructor parameters for [`MacosFirewallError::try_new`].
#[derive(Debug)]
pub struct MacosFirewallErrorConstructorParams {
    pub disposition: FirewallDisposition,
    pub cause: MacosFirewallCause,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Two-arm fallible boundary construction return type for [`MacosFirewallError::try_new`] and [`MacosFirewallError::try_from_idempotency_store_error`].
pub type MacosFirewallErrorTryNewReturn =
    Result<MacosFirewallError, MacosFirewallErrorConstructionError>;

/// Single-struct parameters for infallible pre-effect macOS-local fault construction via [`MacosFirewallError::from_pre_effect_macos_fault`].
#[derive(Debug)]
pub struct MacosFirewallPreEffectFaultParams {
    pub disposition: FirewallPreEffectDisposition,
    pub cause: MacosFirewallLocalCause,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for infallible post-custody macOS-local fault construction via [`MacosFirewallError::from_post_custody_macos_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosFirewallPostCustodyFaultParams {
    pub disposition: FirewallPostCustodyDisposition,
    pub cause: MacosFirewallPostCustodyCause,
}

/// Single-struct parameters for infallible declaration-error construction via [`MacosFirewallError::from_declaration_error`].
#[derive(Debug)]
pub struct MacosFirewallDeclarationErrorParams {
    pub disposition: FirewallPreEffectDisposition,
    pub error: FirewallDeclarationError,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for fallible inner [`IdempotencyStoreError`] lifting via [`MacosFirewallError::try_from_idempotency_store_error`].
#[derive(Debug)]
pub struct MacosFirewallIdempotencyStoreErrorParams {
    pub error: IdempotencyStoreError,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Move-only decomposition returned by [`MacosFirewallError::split_unconsumed_presence_nonce`], separating `error_without_presence` from any recovered [`FirewallPresenceNonce`].
pub struct MacosFirewallErrorSplit {
    pub error_without_presence: MacosFirewallError,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Uniquely owned boundary construction error for [`super`] identifier admission and [`MacosFirewallError`] fallible constructors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacosFirewallErrorConstructionError {
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        domain: MacosFirewallErrorDomain,
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed identifier variant in `domain` (including `0_u8`).
    UnknownWireCode {
        domain: MacosFirewallErrorDomain,
        unrecognized_code: u8,
    },
    /// Unconsumed single-use presence nonce was supplied on a post-custody disposition.
    UnconsumedPresenceOnPostCustodyDisposition {
        disposition: FirewallPostCustodyDisposition,
    },
    /// Unconsumed single-use presence nonce was supplied on a replayed settled store failure.
    UnconsumedPresenceOnReplayedStoreFailure,
    /// Disposition contradicts the cause's lifecycle eligibility or inner store disposition.
    IncompatibleDispositionForCause {
        failure_kind: MacosFirewallFailureKind,
        disposition: FirewallDisposition,
    },
}
