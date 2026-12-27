//! Closed error-classification identifiers, secret-free cause and backend-detail types, constructor parameters, thread-safe [`LinuxSecretServiceError`], split result, and boundary validation error for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotId, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
};
use idempotency_store_port::error::IdempotencyStoreError;

/// Closed top-level error classification for [`LinuxSecretServiceError`] (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: LinuxSecretServiceErrorKind orders five closed variants in ascending ALL and nonzero tag order 1..=5 with canonical snake-case spellings.
/// // Arrange: all variants from LinuxSecretServiceErrorKind::ALL.
/// // Act: project tag() and name() across ALL and compare adjacent variants under Ord.
/// // Assert: tags equal [1, 2, 3, 4, 5], spellings match canonical names, and ALL is strictly ascending.
/// use adapter_credential_store_linux_secret_service::error::LinuxSecretServiceErrorKind;
///
/// // Arrange
/// let all = LinuxSecretServiceErrorKind::ALL;
///
/// // Act
/// let tags = all.map(LinuxSecretServiceErrorKind::tag);
/// let names = all.map(LinuxSecretServiceErrorKind::name);
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(tags, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
/// assert_eq!(
///     names,
///     [
///         "holder_principal_unauthorized",
///         "wrapping_key_width_rejected",
///         "slot_lifecycle_violation",
///         "backend_failure",
///         "inner_idempotency_store",
///     ]
/// );
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxSecretServiceErrorKind {
    /// Holder principal outside declared `CredentialStoreHolderScope` (`"holder_principal_unauthorized"`, tag `1_u8`).
    HolderPrincipalUnauthorized,
    /// Wrapping-key width class not admitted by adapter settings (`"wrapping_key_width_rejected"`, tag `2_u8`).
    WrappingKeyWidthRejected,
    /// Wrapping-key slot lifecycle or fencing-token precondition violation (`"slot_lifecycle_violation"`, tag `3_u8`).
    SlotLifecycleViolation,
    /// Local Linux Secret Service D-Bus or kernel keyring failure (`"backend_failure"`, tag `4_u8`).
    BackendFailure,
    /// Inner `idempotency-store-port` failure preserved unchanged (`"inner_idempotency_store"`, tag `5_u8`).
    InnerIdempotencyStore,
}

/// Closed Linux Secret Service D-Bus and kernel keyring backend failure classification confining vendor errors locally (`XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: LinuxSecretServiceBackendFailureKind orders eight closed variants in ascending ALL and nonzero tag order 1..=8 with canonical snake-case spellings.
/// // Arrange: all variants from LinuxSecretServiceBackendFailureKind::ALL.
/// // Act: project tag() and name() across ALL and verify strict ascending Ord ordering.
/// // Assert: tags equal [1..=8], first and last spellings match canonical names, and ALL is strictly ascending.
/// use adapter_credential_store_linux_secret_service::error::LinuxSecretServiceBackendFailureKind;
///
/// // Arrange
/// let all = LinuxSecretServiceBackendFailureKind::ALL;
///
/// // Act
/// let tags = all.map(LinuxSecretServiceBackendFailureKind::tag);
/// let first_name = all[0].name();
/// let last_name = all[7].name();
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(tags, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8]);
/// assert_eq!(first_name, "session_bus_unavailable");
/// assert_eq!(last_name, "protocol_transport_error");
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxSecretServiceBackendFailureKind {
    /// D-Bus session bus or Secret Service daemon unavailable (`"session_bus_unavailable"`, tag `1_u8`).
    SessionBusUnavailable,
    /// Target Secret Service collection is locked (`"collection_locked"`, tag `2_u8`).
    CollectionLocked,
    /// D-Bus or kernel keyring permission denied (`"permission_denied"`, tag `3_u8`).
    PermissionDenied,
    /// Requested wrapping-key slot absent in backend storage (`"slot_not_found"`, tag `4_u8`).
    SlotNotFound,
    /// Backend slot state conflicted with the requested lifecycle transition (`"slot_state_conflict"`, tag `5_u8`).
    SlotStateConflict,
    /// Stored custody envelope or key material failed structural or integrity checks (`"corrupted_stored_material"`, tag `6_u8`).
    CorruptedStoredMaterial,
    /// Bounded Secret Service or keyring call exceeded its configured deadline (`"deadline_exceeded"`, tag `7_u8`).
    DeadlineExceeded,
    /// D-Bus wire or transport protocol failure (`"protocol_transport_error"`, tag `8_u8`).
    ProtocolTransportError,
}

/// Secret-free closed pre-effect adapter refusal cause (`IW-04`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxSecretServicePreEffectCause {
    /// Holder principal outside `CredentialStoreHolderScope` (raw principal bytes omitted from diagnostics).
    HolderPrincipalUnauthorized,
    /// Wrapping-key width class not admitted by this adapter's settings.
    WrappingKeyWidthRejected {
        /// Optional rejected [`WrappingKeyWidthClass`] when known at the boundary.
        width_class: Option<WrappingKeyWidthClass>,
    },
    /// Slot lifecycle state or fencing-token precondition failed before keystore mutation.
    SlotLifecycleViolation {
        /// Target wrapping-key slot identifier.
        slot_id: WrappingKeySlotId,
        /// Expected slot lifecycle state when applicable.
        expected_state: Option<WrappingKeySlotLifecycleState>,
        /// Observed slot lifecycle state when present.
        observed_state: Option<WrappingKeySlotLifecycleState>,
        /// Fencing token associated with the violated transition when present.
        fencing_token: Option<FencingToken>,
    },
}

/// Secret-free closed Linux Secret Service backend failure detail confining D-Bus and keyring diagnostics (`CR-07`, `XA-04@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxSecretServiceBackendFailureDetail {
    /// Closed backend failure classification.
    pub failure_kind: LinuxSecretServiceBackendFailureKind,
    /// Optional wrapping-key slot identifier associated with the failure.
    pub slot_id: Option<WrappingKeySlotId>,
    /// Optional fencing token associated with the failure.
    pub fencing_token: Option<FencingToken>,
}

/// Move-only boundary cause input pairing pre-effect refusals, backend failures, and inner [`IdempotencyStoreError`] values.
#[derive(PartialEq, Eq)]
pub enum LinuxSecretServiceCauseInput {
    /// Pre-effect adapter refusal cause.
    PreEffect(LinuxSecretServicePreEffectCause),
    /// Confined Linux Secret Service D-Bus or kernel keyring backend failure detail.
    Backend(LinuxSecretServiceBackendFailureDetail),
    /// Inner `idempotency-store-port` error preserved unchanged.
    InnerIdempotencyStore(Box<IdempotencyStoreError>),
}

/// Borrowed inspection view of a [`LinuxSecretServiceError`] cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxSecretServiceCauseView<'a> {
    /// Borrowed pre-effect adapter refusal cause.
    PreEffect(LinuxSecretServicePreEffectCause),
    /// Borrowed confined backend failure detail.
    Backend(LinuxSecretServiceBackendFailureDetail),
    /// Borrowed inner [`IdempotencyStoreError`] preserved unchanged.
    InnerIdempotencyStore(&'a IdempotencyStoreError),
}

/// Typed constructor parameters for [`LinuxSecretServiceError::new_pre_effect_cause`].
#[derive(Debug)]
pub struct PreEffectCauseErrorParams {
    /// Narrowed pre-effect disposition admitting unconsumed wrapper move recovery.
    pub disposition: PreEffectCredentialStoreDisposition,
    /// Credential-store operation during which the refusal occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Closed pre-effect adapter refusal cause.
    pub cause: LinuxSecretServicePreEffectCause,
    /// Unconsumed single-use and secret wrappers returned by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Typed constructor parameters for [`LinuxSecretServiceError::new_pre_effect_backend_failure`].
#[derive(Debug)]
pub struct PreEffectBackendFailureParams {
    /// Narrowed pre-effect disposition admitting unconsumed wrapper move recovery.
    pub disposition: PreEffectCredentialStoreDisposition,
    /// Credential-store operation during which the backend failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Closed backend failure detail.
    pub detail: LinuxSecretServiceBackendFailureDetail,
    /// Unconsumed single-use and secret wrappers returned by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Typed constructor parameters for [`LinuxSecretServiceError::new_post_custody_backend_failure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostCustodyBackendFailureParams {
    /// Narrowed post-custody or unsettled in-flight disposition.
    pub disposition: PostCustodyCredentialStoreDisposition,
    /// Credential-store operation during which the post-custody backend failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Closed backend failure detail.
    pub detail: LinuxSecretServiceBackendFailureDetail,
}

/// Typed constructor parameters for [`LinuxSecretServiceError::new_pre_effect_inner_idempotency`].
#[derive(Debug)]
pub struct PreEffectInnerIdempotencyParams {
    /// Narrowed pre-effect disposition admitting unconsumed wrapper move recovery.
    pub disposition: PreEffectCredentialStoreDisposition,
    /// Credential-store operation during which the inner idempotency-store error occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Inner [`IdempotencyStoreError`] preserved unchanged.
    pub source: IdempotencyStoreError,
    /// Unconsumed single-use and secret wrappers returned by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Typed constructor parameters for [`LinuxSecretServiceError::new_post_custody_inner_idempotency`].
#[derive(Debug, PartialEq, Eq)]
pub struct PostCustodyInnerIdempotencyParams {
    /// Narrowed post-custody or unsettled in-flight disposition.
    pub disposition: PostCustodyCredentialStoreDisposition,
    /// Credential-store operation during which the inner idempotency-store error occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Inner [`IdempotencyStoreError`] preserved unchanged.
    pub source: IdempotencyStoreError,
}

/// Unvalidated boundary constructor parameters for [`LinuxSecretServiceError::try_new`].
#[derive(Debug)]
pub struct LinuxSecretServiceErrorConstructorParams {
    /// Concrete-independent credential-store failure disposition.
    pub disposition: CredentialStoreDisposition,
    /// Credential-store operation during which the failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Boundary cause input (pre-effect refusal, backend failure, or inner idempotency-store error).
    pub cause: LinuxSecretServiceCauseInput,
    /// Candidate unconsumed wrapper bundle; must be empty on post-custody dispositions.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Two-arm return type for [`LinuxSecretServiceError::try_new`].
pub type LinuxSecretServiceErrorReturn =
    Result<LinuxSecretServiceError, LinuxSecretServiceErrorValidationError>;

pub(super) enum LinuxSecretServiceErrorState {
    PreEffectCause {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        cause: LinuxSecretServicePreEffectCause,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    PreEffectBackendFailure {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        detail: LinuxSecretServiceBackendFailureDetail,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    PostCustodyBackendFailure {
        disposition: PostCustodyCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        detail: LinuxSecretServiceBackendFailureDetail,
    },
    PreEffectInnerIdempotency {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        source: IdempotencyStoreError,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    PostCustodyInnerIdempotency {
        disposition: PostCustodyCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        source: IdempotencyStoreError,
    },
}

/// Uniquely owned pointer-sized thread-safe member error for `adapter-credential-store-linux-secret-service` (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT-CAUSE, BRANCH-ERROR-INSPECT-CONTEXT-AND-CAUSE, BRANCH-ERROR-INTO-CREDENTIAL-STORE-PRE-EFFECT, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: LinuxSecretServiceError::new_pre_effect_cause is pointer-sized (< 128 bytes), omits secret bytes in Debug/Display, and into_credential_store_error hoists unconsumed wrappers while boxing the member error under LinuxSecretService.
/// // Arrange: a 256-bit SecretWrapper inside CredentialStoreUnconsumedInputs paired with HolderPrincipalUnauthorized.
/// // Act: construct LinuxSecretServiceError via new_pre_effect_cause, inspect size, metadata, and diagnostics, then convert via into_credential_store_error and recover unconsumed wrappers.
/// // Assert: size equals usize (< 128), Display/Debug omit secret bytes, CredentialStoreError carries LinuxSecretService and downcasts to &LinuxSecretServiceError, and recovered secret bytes match intact.
/// use adapter_credential_store_linux_secret_service::declaration::MEMBER_IDENTIFIER;
/// use adapter_credential_store_linux_secret_service::error::{
///     LinuxSecretServiceError, LinuxSecretServiceErrorKind, LinuxSecretServicePreEffectCause,
///     PreEffectCauseErrorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreOperationKind, WrappingKeyWidthClass,
/// };
/// use credential_store_port::error::{
///     CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
///     PreEffectCredentialStoreDisposition,
/// };
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
///     secret_bytes: b"LINUX_DOCTEST_WRAPPING_KEY_00001".to_vec(),
/// })?;
/// let unconsumed_inputs = CredentialStoreUnconsumedInputs {
///     single_use_wrapping_key: None,
///     secret_material: Some(secret),
/// };
///
/// // Act
/// let err = LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
///     disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
///     operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
///     cause: LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized,
///     unconsumed_inputs,
/// });
/// let error_size = std::mem::size_of::<LinuxSecretServiceError>();
/// let error_kind = err.error_kind();
/// let rendered = format!("{err}");
/// let debug_rendered = format!("{err:?}");
/// let family_err = err.into_credential_store_error();
/// let member_id = family_err.member_identifier();
/// let downcast_kind = family_err
///     .member_source_as::<LinuxSecretServiceError>()
///     .map(LinuxSecretServiceError::error_kind);
/// let recovered = family_err.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert_eq!(error_kind, LinuxSecretServiceErrorKind::HolderPrincipalUnauthorized);
/// assert!(!rendered.contains("LINUX_DOCTEST_WRAPPING_KEY_00001"));
/// assert!(!debug_rendered.contains("LINUX_DOCTEST_WRAPPING_KEY_00001"));
/// assert_eq!(member_id, Some(MEMBER_IDENTIFIER));
/// assert_eq!(downcast_kind, Some(LinuxSecretServiceErrorKind::HolderPrincipalUnauthorized));
/// assert_eq!(
///     recovered
///         .secret_material
///         .as_ref()
///         .map(SecretWrapper::expose_secret_bytes),
///     Some(b"LINUX_DOCTEST_WRAPPING_KEY_00001".as_slice())
/// );
/// assert_eq!(
///     CredentialStoreDisposition::ValueRefusal,
///     PreEffectCredentialStoreDisposition::ValueRefusal.into_disposition()
/// );
/// Ok::<(), SecretWrapperError>(())
/// ```
pub struct LinuxSecretServiceError {
    pub(super) state: Box<LinuxSecretServiceErrorState>,
}

/// Move-only result of [`LinuxSecretServiceError::split_unconsumed_inputs`] separating unconsumed wrappers from the member error without losing any inner [`IdempotencyStoreError`].
pub struct LinuxSecretServiceErrorSplit {
    /// Member error preserving disposition, operation, and cause with empty unconsumed inputs.
    pub error_without_inputs: LinuxSecretServiceError,
    /// Extracted unconsumed single-use and secret wrappers (empty on post-custody arms).
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Secret-free uniquely owned boundary validation error returned by [`LinuxSecretServiceError::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxSecretServiceErrorValidationError {
    /// Unconsumed wrappers were supplied alongside a post-custody or unsettled in-flight disposition.
    UnconsumedInputsOnPostCustodyDisposition {
        /// The post-custody disposition that refused unconsumed wrappers.
        disposition: CredentialStoreDisposition,
    },
    /// A pre-effect-only adapter cause was paired with a post-custody disposition.
    PostCustodyDispositionOnPreEffectCause {
        /// The post-custody disposition that refused the pre-effect cause.
        disposition: CredentialStoreDisposition,
        /// Closed classification of the pre-effect cause.
        error_kind: LinuxSecretServiceErrorKind,
    },
}
