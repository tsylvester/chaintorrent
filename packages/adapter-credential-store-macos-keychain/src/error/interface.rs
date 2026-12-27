//! Public closed failure-classification identifiers, cause sums, constructor parameters, split recovery bundle, thread-safe [`MacosKeychainError`], and validation error for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use credential_store_port::declaration::{CredentialStoreOperationKind, WrappingKeySlotId};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
};
use idempotency_store_port::error::IdempotencyStoreError;

/// Closed operating-system macOS Keychain (`Security.framework`) failure classification confining vendor handles and `OSStatus` codes locally (`IW-04`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: MacosKeychainOsFailureKind orders its eight variants in strictly ascending tag order 1..=8 with canonical snake-case names.
/// // Arrange: MacosKeychainOsFailureKind::ALL, KeychainLocked, and SystemCallFailed.
/// // Act: project tag() across ALL, compare KeychainLocked < SystemCallFailed, and read name() on both.
/// // Assert: tags equal 1..=8, KeychainLocked orders before SystemCallFailed, and their names equal "keychain_locked" and "system_call_failed".
/// use adapter_credential_store_macos_keychain::error::MacosKeychainOsFailureKind;
///
/// // Arrange
/// let locked = MacosKeychainOsFailureKind::KeychainLocked;
/// let syscall = MacosKeychainOsFailureKind::SystemCallFailed;
///
/// // Act
/// let tags = MacosKeychainOsFailureKind::ALL.map(MacosKeychainOsFailureKind::tag);
/// let locked_name = locked.name();
/// let syscall_name = syscall.name();
///
/// // Assert
/// assert_eq!(tags, [1_u8, 2, 3, 4, 5, 6, 7, 8]);
/// assert!(locked < syscall);
/// assert_eq!(locked_name, "keychain_locked");
/// assert_eq!(syscall_name, "system_call_failed");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosKeychainOsFailureKind {
    /// Target keychain is locked and cannot authorize item access (`"keychain_locked"`, tag `1_u8`).
    KeychainLocked,
    /// Keychain access control or user-presence authorization denied the operation (`"access_denied"`, tag `2_u8`).
    AccessDenied,
    /// Requested wrapping-key slot item does not exist in the holder namespace (`"slot_not_found"`, tag `3_u8`).
    SlotNotFound,
    /// Target wrapping-key slot item already exists in the holder namespace (`"duplicate_slot"`, tag `4_u8`).
    DuplicateSlot,
    /// Stored Keychain item bytes failed structural or version-header decoding (`"corrupt_item"`, tag `5_u8`).
    CorruptItem,
    /// Operating-system Keychain call exceeded the configured call deadline (`"deadline_exceeded"`, tag `6_u8`).
    DeadlineExceeded,
    /// Operating-system Keychain service or backend is unavailable (`"backend_unavailable"`, tag `7_u8`).
    BackendUnavailable,
    /// Other `Security.framework` operating-system call failure (`"system_call_failed"`, tag `8_u8`).
    SystemCallFailed,
}

/// Closed adapter-local wrapping-key slot precondition failure classification (`IW-04`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosKeychainSlotPreconditionKind {
    /// Target slot lifecycle state disagrees with the operation's required state (`"unexpected_slot_state"`, tag `1_u8`).
    UnexpectedSlotState,
    /// Rotation requested without an existing active prior slot (`"missing_prior_active_slot"`, tag `2_u8`).
    MissingPriorActiveSlot,
    /// Retirement requested without an active replacement slot (`"missing_active_replacement_slot"`, tag `3_u8`).
    MissingActiveReplacementSlot,
    /// Presented wrapping-key width disagrees with the admitted stage plan (`"wrapping_key_width_mismatch"`, tag `4_u8`).
    WrappingKeyWidthMismatch,
    /// Operation requiring a single-use wrapping key received `None` (`"missing_single_use_wrapping_key"`, tag `5_u8`).
    MissingSingleUseWrappingKey,
    /// Operation forbidding a single-use wrapping key received `Some` (`"unexpected_single_use_wrapping_key"`, tag `6_u8`).
    UnexpectedSingleUseWrappingKey,
}

/// Closed cause-category identifier for [`MacosKeychainCause`] (`IW-04`, `CR-07`, `XA-04@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosKeychainCauseKind {
    /// Operating-system macOS Keychain failure (`"os_keychain"`, tag `1_u8`).
    OsKeychain,
    /// Holder principal outside declared `CredentialStoreHolderScope` (`"holder_scope_refused"`, tag `2_u8`).
    HolderScopeRefused,
    /// Local slot lifecycle or width precondition refusal (`"slot_precondition"`, tag `3_u8`).
    SlotPrecondition,
    /// Inner `idempotency-store-port` error preserved unchanged (`"idempotency_store"`, tag `4_u8`).
    IdempotencyStore,
    /// Inner `boundary-wrappers` idempotency-primitive error preserved unchanged (`"idempotency_primitive"`, tag `5_u8`).
    IdempotencyPrimitive,
    /// Inner `boundary-wrappers` secret-wrapper error preserved unchanged (`"secret_boundary"`, tag `6_u8`).
    SecretBoundary,
    /// Inner `boundary-wrappers` single-use-wrapper error preserved unchanged (`"single_use_boundary"`, tag `7_u8`).
    SingleUseBoundary,
}

/// Closed move-only cause sum for [`MacosKeychainError`] confining OS status codes locally and preserving inner errors unchanged (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, XA-04@v2, BRANCH-CAUSE-PROJECTIONS, BRANCH-POST-CUSTODY-CAUSE-WIDENING
/// // Contract: PostCustodyMacosKeychainCause widens losslessly into a post-custody-admitted MacosKeychainCause preserving failure kind and OS status code.
/// // Arrange: PostCustodyMacosKeychainCause::OsKeychain with KeychainLocked and status -25308.
/// // Act: widen via into_cause() and inspect cause_kind(), is_admitted_post_custody(), os_failure_kind(), and os_status_code().
/// // Assert: cause_kind is OsKeychain, is_admitted_post_custody is true, os_failure_kind is Some(KeychainLocked), and os_status_code is Some(-25308).
/// use adapter_credential_store_macos_keychain::error::{
///     MacosKeychainCauseKind, MacosKeychainOsFailureKind, PostCustodyMacosKeychainCause,
/// };
///
/// // Arrange
/// let post_cause = PostCustodyMacosKeychainCause::OsKeychain {
///     kind: MacosKeychainOsFailureKind::KeychainLocked,
///     os_status_code: Some(-25308),
///     target_slot_id: None,
/// };
///
/// // Act
/// let cause = post_cause.into_cause();
///
/// // Assert
/// assert_eq!(cause.cause_kind(), MacosKeychainCauseKind::OsKeychain);
/// assert!(cause.is_admitted_post_custody());
/// assert_eq!(cause.os_failure_kind(), Some(MacosKeychainOsFailureKind::KeychainLocked));
/// assert_eq!(cause.os_status_code(), Some(-25308));
/// ```
pub enum MacosKeychainCause {
    /// Operating-system macOS Keychain (`Security.framework`) failure carrying zero raw secrets or platform handles.
    OsKeychain {
        /// Closed operating-system failure classification.
        kind: MacosKeychainOsFailureKind,
        /// Optional non-secret `Security.framework` `OSStatus` numeric code.
        os_status_code: Option<i32>,
        /// Optional target wrapping-key slot identifier.
        target_slot_id: Option<WrappingKeySlotId>,
    },
    /// Holder principal fell outside the declared `CredentialStoreHolderScope` under `IW-04`.
    HolderScopeRefused,
    /// Local wrapping-key slot precondition refusal prior to durable custody transfer.
    SlotPrecondition {
        /// Closed slot precondition failure classification.
        kind: MacosKeychainSlotPreconditionKind,
        /// Target wrapping-key slot identifier that failed the precondition.
        target_slot_id: WrappingKeySlotId,
    },
    /// Inner `IdempotencyStoreError` preserved unchanged inside uniquely owned `Box`.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Inner `IdempotencyPrimitiveError` preserved unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Inner `SecretWrapperError` preserved unchanged.
    SecretBoundary(SecretWrapperError),
    /// Inner `SingleUseWrapperError` preserved unchanged.
    SingleUseBoundary(SingleUseWrapperError),
}

/// Closed post-custody subset of [`MacosKeychainCause`] making local pre-effect causes unrepresentable after durable custody transfer (`IW-04`, `XA-04@v2`).
pub enum PostCustodyMacosKeychainCause {
    /// Operating-system macOS Keychain failure observed after custody transfer.
    OsKeychain {
        /// Closed operating-system failure classification.
        kind: MacosKeychainOsFailureKind,
        /// Optional non-secret `Security.framework` `OSStatus` numeric code.
        os_status_code: Option<i32>,
        /// Optional target wrapping-key slot identifier.
        target_slot_id: Option<WrappingKeySlotId>,
    },
    /// Inner `IdempotencyStoreError` observed after custody transfer.
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Typed constructor parameters for [`MacosKeychainError::new_pre_effect`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PreEffectMacosKeychainErrorParams {
    /// Narrowed pre-effect disposition admitting unconsumed wrapper return by move.
    pub disposition: PreEffectCredentialStoreDisposition,
    /// Credential-store operation being executed when the pre-effect failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Adapter cause classification or preserved inner error.
    pub cause: MacosKeychainCause,
    /// Unconsumed single-use and secret wrappers returned intact by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Typed constructor parameters for [`MacosKeychainError::new_post_custody`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PostCustodyMacosKeychainErrorParams {
    /// Narrowed post-custody or unsettled in-flight disposition.
    pub disposition: PostCustodyCredentialStoreDisposition,
    /// Credential-store operation being executed when the post-custody failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Narrowed post-custody cause excluding local pre-effect causes by type.
    pub cause: PostCustodyMacosKeychainCause,
}

/// Unvalidated boundary constructor parameters for [`MacosKeychainError::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MacosKeychainErrorConstructorParams {
    /// Concrete-independent credential-store failure disposition.
    pub disposition: CredentialStoreDisposition,
    /// Credential-store operation being executed when the failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Adapter cause classification or preserved inner error.
    pub cause: MacosKeychainCause,
    /// Candidate unconsumed wrapper bundle; must be empty on post-custody dispositions.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Two-arm return type for [`MacosKeychainError::try_new`].
pub type MacosKeychainErrorReturn = Result<MacosKeychainError, MacosKeychainErrorValidationError>;

/// Move-only split result returned by [`MacosKeychainError::split_unconsumed_inputs`].
pub struct MacosKeychainErrorSplit {
    /// Preserved [`MacosKeychainError`] carrying empty unconsumed inputs and intact inner error sources.
    pub error_without_inputs: MacosKeychainError,
    /// Unconsumed single-use and secret wrappers extracted by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

pub(super) enum MacosKeychainErrorState {
    PreEffect {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        cause: MacosKeychainCause,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    PostCustody {
        disposition: PostCustodyCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        cause: MacosKeychainCause,
    },
}

/// Uniquely owned thread-safe pointer-sized member error for `adapter-credential-store-macos-keychain` (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT, BRANCH-ERROR-INTO-CREDENTIAL-STORE-ERROR-PRE-EFFECT, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: MacosKeychainError is pointer-sized (< 128 bytes), emits secret-free Display/Debug, and lifts into CredentialStoreError preserving downcast and move-recovered unconsumed inputs.
/// // Arrange: a 256-bit wrapping-key SecretWrapper inside CredentialStoreUnconsumedInputs on a PreEffectFailure StoreWrappingKey error.
/// // Act: construct MacosKeychainError via new_pre_effect, check size_of, format Display/Debug, lift via into_credential_store_error(), downcast, and recover unconsumed inputs.
/// // Assert: size_of equals size_of::<usize>() (< 128), Display/Debug omit secret bytes, lifted error downcasts to MacosKeychainError with MacosKeychain member_identifier, and recovered secret bytes match exactly.
/// use adapter_credential_store_macos_keychain::error::{
///     MacosKeychainCause, MacosKeychainError, MacosKeychainOsFailureKind,
///     PreEffectMacosKeychainErrorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeyWidthClass,
/// };
/// use credential_store_port::error::{
///     CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
/// };
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
///     secret_bytes: b"DOCTEST_MACOS_KEYCHAIN_SECRET_01".to_vec(),
/// })?;
/// let err = MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
///     disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
///     operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
///     cause: MacosKeychainCause::OsKeychain {
///         kind: MacosKeychainOsFailureKind::KeychainLocked,
///         os_status_code: Some(-25308),
///         target_slot_id: None,
///     },
///     unconsumed_inputs: CredentialStoreUnconsumedInputs {
///         single_use_wrapping_key: None,
///         secret_material: Some(secret),
///     },
/// });
///
/// // Act
/// let error_size = std::mem::size_of::<MacosKeychainError>();
/// let display = format!("{err}");
/// let debug = format!("{err:?}");
/// let lifted = err.into_credential_store_error();
/// let member_id = lifted.member_identifier();
/// let downcast_ok = lifted.member_source_as::<MacosKeychainError>().is_some();
/// let recovered = lifted.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert!(!display.contains("DOCTEST_MACOS_KEYCHAIN_SECRET_01"));
/// assert!(!debug.contains("DOCTEST_MACOS_KEYCHAIN_SECRET_01"));
/// assert_eq!(member_id, Some(CredentialStoreIdentifier::MacosKeychain));
/// assert!(downcast_ok);
/// assert_eq!(
///     recovered
///         .secret_material
///         .as_ref()
///         .map(SecretWrapper::expose_secret_bytes),
///     Some(b"DOCTEST_MACOS_KEYCHAIN_SECRET_01".as_slice())
/// );
/// Ok::<(), SecretWrapperError>(())
/// ```
pub struct MacosKeychainError {
    pub(super) state: Box<MacosKeychainErrorState>,
}

/// Secret-free uniquely owned boundary validation error returned by [`MacosKeychainError::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacosKeychainErrorValidationError {
    /// Unconsumed wrappers were supplied alongside a post-custody or unsettled in-flight disposition.
    UnconsumedInputsOnPostCustody {
        /// The post-custody disposition that refused unconsumed wrappers.
        disposition: CredentialStoreDisposition,
    },
    /// Post-custody disposition was paired with a local pre-effect cause.
    PostCustodyDispositionOnLocalPrecondition {
        /// The post-custody disposition that refused the local pre-effect cause.
        disposition: CredentialStoreDisposition,
        /// The local pre-effect cause kind rejected on the post-custody disposition.
        cause_kind: MacosKeychainCauseKind,
    },
}
