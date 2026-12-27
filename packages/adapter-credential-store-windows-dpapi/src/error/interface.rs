//! Public closed failure-classification identifiers, local backend detail, cause sums, constructor parameters, split recovery bundle, validation error, and uniquely owned [`WindowsDpapiError`] for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotId, WrappingKeyWidthClass,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreError};

/// Closed failure-cause partition separating local Windows DPAPI backend failures from propagated inner [`IdempotencyStoreError`] failures (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: WindowsDpapiErrorCauseKind exposes ALL in strictly ascending Ord and nonzero tag order with distinct canonical snake-case names.
/// // Arrange: all variants from WindowsDpapiErrorCauseKind::ALL.
/// // Act: project tag() and name() across ALL and compare adjacent variants.
/// // Assert: DpapiBackend orders before IdempotencyStore with tags [1, 2] and names ["dpapi_backend", "idempotency_store"].
/// use adapter_credential_store_windows_dpapi::error::WindowsDpapiErrorCauseKind;
///
/// // Arrange
/// let all = WindowsDpapiErrorCauseKind::ALL;
///
/// // Act
/// let tags = all.map(WindowsDpapiErrorCauseKind::tag);
/// let names = all.map(WindowsDpapiErrorCauseKind::name);
///
/// // Assert
/// assert!(all[0] < all[1]);
/// assert_eq!(tags, [1_u8, 2_u8]);
/// assert_eq!(names, ["dpapi_backend", "idempotency_store"]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsDpapiErrorCauseKind {
    /// Local Windows DPAPI operating-system backend failure (`"dpapi_backend"`, tag `1_u8`).
    DpapiBackend,
    /// Propagated inner [`IdempotencyStoreError`] failure (`"idempotency_store"`, tag `2_u8`).
    IdempotencyStore,
}

/// Closed local Windows DPAPI backend failure classification keeping Win32 handles, OS buffer pointers, and vendor structures private (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: WindowsDpapiBackendFailureKind exposes ALL in strictly ascending Ord and nonzero tag order (1..=11) with distinct canonical snake-case names.
/// // Arrange: all variants from WindowsDpapiBackendFailureKind::ALL.
/// // Act: project tag() and name() for the first and last variants and verify pairwise ascending order.
/// // Assert: tags span 1..=11 in strictly ascending order with "protect_data_failed" first and "post_effect_verification_failed" last.
/// use adapter_credential_store_windows_dpapi::error::WindowsDpapiBackendFailureKind;
///
/// // Arrange
/// let all = WindowsDpapiBackendFailureKind::ALL;
///
/// // Act
/// let tags = all.map(WindowsDpapiBackendFailureKind::tag);
/// let first_name = all[0].name();
/// let last_name = all[10].name();
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(tags, [1_u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
/// assert_eq!(first_name, "protect_data_failed");
/// assert_eq!(last_name, "post_effect_verification_failed");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsDpapiBackendFailureKind {
    /// Win32 `CryptProtectData` failed before persisting protected material (`"protect_data_failed"`, tag `1_u8`).
    ProtectDataFailed,
    /// Win32 `CryptUnprotectData` failed while decrypting protected material (`"unprotect_data_failed"`, tag `2_u8`).
    UnprotectDataFailed,
    /// Requested wrapping-key slot identifier does not exist in the holder namespace (`"slot_not_found"`, tag `3_u8`).
    SlotNotFound,
    /// Target wrapping-key slot identifier already exists in the holder namespace (`"slot_already_exists"`, tag `4_u8`).
    SlotAlreadyExists,
    /// Target wrapping-key slot lifecycle state conflicts with the requested transition (`"slot_state_conflict"`, tag `5_u8`).
    SlotStateConflict,
    /// Caller holder principal is not authorized for the configured holder scope (`"holder_principal_unauthorized"`, tag `6_u8`).
    HolderPrincipalUnauthorized,
    /// Persisted slot record failed structural or integrity decoding (`"slot_record_corrupted"`, tag `7_u8`).
    SlotRecordCorrupted,
    /// Bounded Windows DPAPI backend operation exceeded the configured call deadline (`"deadline_exceeded"`, tag `8_u8`).
    DeadlineExceeded,
    /// Windows DPAPI subsystem or backing store is unavailable (`"backend_unavailable"`, tag `9_u8`).
    BackendUnavailable,
    /// Local filesystem or backing-store I/O failed (`"storage_io_failed"`, tag `10_u8`).
    StorageIoFailed,
    /// Post-effect verification detected an inconsistent persisted state (`"post_effect_verification_failed"`, tag `11_u8`).
    PostEffectVerificationFailed,
}

/// Secret-free local Windows DPAPI backend failure context (`IW-04`, `CR-07`, `XA-04@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsDpapiBackendDetail {
    /// Closed local backend failure classification.
    pub failure_kind: WindowsDpapiBackendFailureKind,
    /// Optional non-secret wrapping-key slot identifier implicated by the failure.
    pub slot_id: Option<WrappingKeySlotId>,
    /// Optional expected symmetric wrapping-key width class.
    pub expected_width: Option<WrappingKeyWidthClass>,
    /// Optional fencing token active when the failure occurred.
    pub fencing_token: Option<FencingToken>,
    /// Optional non-secret Win32 `GetLastError` or `HRESULT` diagnostic code.
    pub win32_error_code: Option<u32>,
}

/// Move-only boundary constructor cause sum partitioning local DPAPI backend details from propagated inner [`IdempotencyStoreError`] values.
pub enum WindowsDpapiCauseInput {
    /// Local Windows DPAPI backend failure detail.
    DpapiBackend(WindowsDpapiBackendDetail),
    /// Propagated inner [`IdempotencyStoreError`] preserved unchanged.
    IdempotencyStore(IdempotencyStoreError),
}

/// Borrowed inspection view of a [`WindowsDpapiError`] cause.
#[derive(Clone, Copy, Debug)]
pub enum WindowsDpapiCauseView<'a> {
    /// Borrowed local Windows DPAPI backend failure detail.
    DpapiBackend(&'a WindowsDpapiBackendDetail),
    /// Borrowed inner [`IdempotencyStoreError`].
    IdempotencyStore(&'a IdempotencyStoreError),
}

/// Typed constructor parameters for [`WindowsDpapiError::new_pre_effect_backend`].
#[derive(Debug)]
pub struct PreEffectBackendErrorParams {
    /// Narrowed pre-effect disposition admitting unconsumed wrapper move recovery.
    pub disposition: PreEffectCredentialStoreDisposition,
    /// Credential-store operation executing when the local DPAPI backend failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Secret-free local Windows DPAPI backend failure context.
    pub detail: WindowsDpapiBackendDetail,
    /// Unconsumed single-use and secret wrappers returned intact by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Typed constructor parameters for [`WindowsDpapiError::new_post_custody_backend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostCustodyBackendErrorParams {
    /// Narrowed post-custody or unsettled in-flight disposition.
    pub disposition: PostCustodyCredentialStoreDisposition,
    /// Credential-store operation executing when the post-custody backend failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Secret-free local Windows DPAPI backend failure context.
    pub detail: WindowsDpapiBackendDetail,
}

/// Typed constructor parameters for [`WindowsDpapiError::new_idempotency_store`].
#[derive(Debug)]
pub struct IdempotencyStoreErrorParams {
    /// Credential-store operation executing when the inner idempotency store failed.
    pub operation_kind: CredentialStoreOperationKind,
    /// Propagated inner [`IdempotencyStoreError`] preserved unchanged.
    pub source: IdempotencyStoreError,
}

/// Typed boundary propagation parameters for [`WindowsDpapiError::from_idempotency_store_error`].
#[derive(Debug)]
pub struct FromIdempotencyStoreErrorParams {
    /// Credential-store operation executing when the inner idempotency store failed.
    pub operation_kind: CredentialStoreOperationKind,
    /// Propagated inner [`IdempotencyStoreError`] preserved unchanged.
    pub source: IdempotencyStoreError,
    /// Candidate unconsumed wrapper bundle; must be empty when `source.disposition()` is post-custody.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Unvalidated boundary constructor parameters for [`WindowsDpapiError::try_new`].
#[derive(Debug)]
pub struct WindowsDpapiErrorConstructorParams {
    /// Declared credential-store failure disposition.
    pub disposition: CredentialStoreDisposition,
    /// Credential-store operation during which the failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Local DPAPI backend detail or propagated inner [`IdempotencyStoreError`].
    pub cause: WindowsDpapiCauseInput,
    /// Candidate unconsumed wrapper bundle; must be empty on post-custody dispositions.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Two-arm return type for [`WindowsDpapiError::from_idempotency_store_error`] and [`WindowsDpapiError::try_new`].
pub type WindowsDpapiErrorReturn = Result<WindowsDpapiError, WindowsDpapiErrorValidationError>;

/// Consuming split bundle detaching unconsumed wrappers while preserving [`WindowsDpapiError`] and any inner [`IdempotencyStoreError`] unchanged.
pub struct WindowsDpapiErrorSplit {
    /// Preserved [`WindowsDpapiError`] with empty unconsumed-input storage.
    pub error_without_inputs: WindowsDpapiError,
    /// Detached unconsumed single-use and secret wrappers moved out intact.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

pub(super) enum WindowsDpapiErrorState {
    PreEffectBackend {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        detail: WindowsDpapiBackendDetail,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    PostCustodyBackend {
        disposition: PostCustodyCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        detail: WindowsDpapiBackendDetail,
    },
    PreEffectIdempotencyStore {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        source: IdempotencyStoreError,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    PostCustodyIdempotencyStore {
        disposition: PostCustodyCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        source: IdempotencyStoreError,
    },
}

/// Uniquely owned thread-safe member error for the Windows DPAPI credential-store adapter (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT-BACKEND, BRANCH-ERROR-INSPECT-METADATA-AND-CAUSE, BRANCH-ERROR-INTO-CREDENTIAL-STORE-PRE-EFFECT, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: WindowsDpapiError::new_pre_effect_backend seals pointer-sized (< 128 bytes) boxed state, exposes secret-free metadata/diagnostics, and converts into CredentialStoreError bound to WINDOWS_DPAPI_IDENTIFIER while moving unconsumed wrappers intact.
/// // Arrange: a 256-bit wrapping-key SecretWrapper inside CredentialStoreUnconsumedInputs and a ProtectDataFailed WindowsDpapiBackendDetail.
/// // Act: construct WindowsDpapiError, measure size_of, inspect member_identifier/disposition/cause_kind/Display/Debug, convert via into_credential_store_error, downcast member source, and extract unconsumed inputs.
/// // Assert: size_of equals size_of::<usize>() (< 128), metadata matches WINDOWS_DPAPI_IDENTIFIER and PreEffectFailure, diagnostics omit secret bytes, downcast recovers &WindowsDpapiError, and extracted secret bytes match verbatim.
/// use adapter_credential_store_windows_dpapi::declaration::WINDOWS_DPAPI_IDENTIFIER;
/// use adapter_credential_store_windows_dpapi::error::{
///     PreEffectBackendErrorParams, WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind,
///     WindowsDpapiError, WindowsDpapiErrorCauseKind,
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
///     secret_bytes: b"DPAPI_DOCTEST_SECRET_BYTES_00001".to_vec(),
/// })?;
/// let detail = WindowsDpapiBackendDetail {
///     failure_kind: WindowsDpapiBackendFailureKind::ProtectDataFailed,
///     slot_id: None,
///     expected_width: Some(WrappingKeyWidthClass::Bits256),
///     fencing_token: None,
///     win32_error_code: Some(0x8009_000B_u32),
/// };
///
/// // Act
/// let err = WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
///     disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
///     operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
///     detail,
///     unconsumed_inputs: CredentialStoreUnconsumedInputs {
///         single_use_wrapping_key: None,
///         secret_material: Some(secret),
///     },
/// });
/// let err_size = std::mem::size_of::<WindowsDpapiError>();
/// let member_id = err.member_identifier();
/// let disposition = err.disposition();
/// let cause_kind = err.cause_kind();
/// let display_text = format!("{err}");
/// let debug_text = format!("{err:?}");
/// let family_err = err.into_credential_store_error();
/// let downcast_detail = family_err
///     .member_source_as::<WindowsDpapiError>()
///     .and_then(WindowsDpapiError::backend_detail)
///     .copied();
/// let recovered = family_err.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(err_size, std::mem::size_of::<usize>());
/// assert!(err_size < 128);
/// assert_eq!(member_id, WINDOWS_DPAPI_IDENTIFIER);
/// assert_eq!(disposition, CredentialStoreDisposition::PreEffectFailure);
/// assert_eq!(cause_kind, WindowsDpapiErrorCauseKind::DpapiBackend);
/// assert!(display_text.contains("protect_data_failed"));
/// assert!(!display_text.contains("DPAPI_DOCTEST_SECRET_BYTES_00001"));
/// assert!(!debug_text.contains("DPAPI_DOCTEST_SECRET_BYTES_00001"));
/// assert_eq!(downcast_detail, Some(detail));
/// assert_eq!(
///     recovered
///         .secret_material
///         .as_ref()
///         .map(SecretWrapper::expose_secret_bytes),
///     Some(b"DPAPI_DOCTEST_SECRET_BYTES_00001".as_slice())
/// );
/// Ok::<(), SecretWrapperError>(())
/// ```
pub struct WindowsDpapiError {
    pub(super) state: Box<WindowsDpapiErrorState>,
}

/// Secret-free uniquely owned boundary validation error returned by [`WindowsDpapiError::from_idempotency_store_error`] and [`WindowsDpapiError::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsDpapiErrorValidationError {
    /// Unconsumed wrappers were supplied alongside a post-custody or unsettled in-flight disposition.
    UnconsumedInputsOnPostCustodyDisposition {
        /// The post-custody disposition that refused unconsumed wrappers.
        disposition: CredentialStoreDisposition,
    },
    /// Declared outer disposition disagreed with the inner [`IdempotencyStoreError`] disposition.
    IdempotencyDispositionMismatch {
        /// Outer credential-store disposition declared by the caller.
        declared: CredentialStoreDisposition,
        /// Inner idempotency-store disposition carried by the propagated error.
        inner: IdempotencyStoreDisposition,
    },
}
