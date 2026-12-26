//! Public closed error-kind identifier, uniquely owned error cause, typed failure sum, constructor/split records, and thread-safe [`Aes256GcmAtRestError`] types for [`super`].

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherOperation, AtRestContextFormDescriptor,
    AtRestRecoverableInput,
};
use at_rest_cipher_port::error::{AtRestPostEffectDisposition, AtRestPreEffectDisposition};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use clock_port::declaration::ClockDeclarationError;
use clock_port::error::ClockError;
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::EntropyError;

use crate::declaration::Aes256GcmAtRestDeclarationError;

/// Closed failure-kind identifier classifying every upstream and confined local failure variant in [`Aes256GcmAtRestErrorCause`] (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, IW-05@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-ERROR-KIND-SPELLING
/// // Contract: Aes256GcmAtRestErrorKind::ALL is strictly ascending under Ord and name() returns distinct lowercase snake-case spellings across all 19 variants.
/// // Arrange: Aes256GcmAtRestErrorKind::ALL in declared order and reversed order.
/// // Act: collect reversed ALL into a BTreeSet and inspect name() on representative upstream and local variants.
/// // Assert: BTreeSet reconstruction matches ALL, Entropy spells "entropy", and NonMonotonicClockSample spells "non_monotonic_clock_sample".
/// use std::collections::BTreeSet;
///
/// use adapter_at_rest_cipher_aes_gcm::error::Aes256GcmAtRestErrorKind;
///
/// // Arrange
/// let all = Aes256GcmAtRestErrorKind::ALL;
///
/// // Act
/// let ordered: Vec<Aes256GcmAtRestErrorKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let first_name = Aes256GcmAtRestErrorKind::Entropy.name();
/// let last_name = Aes256GcmAtRestErrorKind::NonMonotonicClockSample.name();
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(first_name, "entropy");
/// assert_eq!(last_name, "non_monotonic_clock_sample");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aes256GcmAtRestErrorKind {
    /// Preserved inner `entropy-port` family error (`"entropy"`).
    Entropy,
    /// Preserved inner `clock-port` family error (`"clock"`).
    Clock,
    /// Preserved `entropy-port::declaration` validation or codec error (`"entropy_declaration"`).
    EntropyDeclaration,
    /// Preserved `clock-port::declaration` validation or codec error (`"clock_declaration"`).
    ClockDeclaration,
    /// Preserved `adapter-at-rest-cipher-aes-gcm::declaration` error (`"adapter_declaration"`).
    AdapterDeclaration,
    /// Preserved `at-rest-cipher-port::declaration` error (`"port_declaration"`).
    PortDeclaration,
    /// Preserved `boundary-wrappers::secret_wrapper` custody error (`"secret_custody"`).
    SecretCustody,
    /// Preserved `boundary-wrappers::single_use_wrapper` custody error (`"single_use_custody"`).
    SingleUseCustody,
    /// Confined private `aes-gcm` AEAD encryption rejection (`"aead_encryption_rejected"`).
    AeadEncryptionRejected,
    /// Confined private `aes-gcm` AEAD tag or AAD authentication failure (`"aead_authentication_failed"`).
    AeadAuthenticationFailed,
    /// Holder-managed wrapping-key slot table reached its admitted maximum (`"managed_key_slot_capacity_exhausted"`).
    ManagedKeySlotCapacityExhausted,
    /// Requested holder-managed wrapping-key slot is absent or already erased (`"managed_key_slot_unavailable"`).
    ManagedKeySlotUnavailable,
    /// Holder-managed wrapping-key slot context binding disagreed with the operation's context form (`"key_slot_binding_mismatch"`).
    KeySlotBindingMismatch,
    /// Decrypted plaintext byte width disagreed with the declared plaintext form bounds (`"ciphertext_payload_size_mismatch"`).
    CiphertextPayloadSizeMismatch,
    /// Operational call deadline elapsed before completion (`"call_deadline_exceeded"`).
    CallDeadlineExceeded,
    /// Private `tokio` blocking cryptographic task aborted or was cancelled (`"blocking_crypto_task_aborted"`).
    BlockingCryptoTaskAborted,
    /// Inner `entropy-port` draw returned an unexpected byte length (`"unexpected_entropy_draw_length"`).
    UnexpectedEntropyDrawLength,
    /// Inner `entropy-port` draw returned an all-zero secret byte buffer (`"all_zero_entropy_output"`).
    AllZeroEntropyOutput,
    /// Inner `clock-port` monotonic observation regressed below call start (`"non_monotonic_clock_sample"`).
    NonMonotonicClockSample,
}

/// Closed uniquely owned secret-free member error cause preserving upstream family/custody errors and confining `aes-gcm` and `tokio` faults (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, IW-05@v3, BRANCH-CAUSE-KIND-PROJECTION, BRANCH-CAUSE-INNER-ENTROPY-SOME, BRANCH-CAUSE-INNER-CLOCK-SOME, BRANCH-CAUSE-INNER-FAMILY-NONE
/// // Contract: Aes256GcmAtRestErrorCause projects its closed Aes256GcmAtRestErrorKind and borrows inner EntropyError or ClockError unchanged while returning None on other variants.
/// // Arrange: Entropy, Clock, and BlockingCryptoTaskAborted cause variants.
/// // Act: inspect kind(), inner_entropy_error(), and inner_clock_error() across all three causes.
/// // Assert: each cause projects its exact kind and borrows only its matching inner family error.
/// use adapter_at_rest_cipher_aes_gcm::error::{
///     Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorKind,
/// };
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
///     ClockRefusalDetail,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyErrorCause, EntropyErrorConstructorParams,
///     EntropyRefusalDetail, EntropySlot,
/// };
///
/// // Arrange
/// let entropy_err = EntropyError::new(EntropyErrorConstructorParams {
///     disposition: EntropyDisposition::PreEffectFailure,
///     cause: EntropyErrorCause::RefusalDetail(EntropyRefusalDetail::ReceiptFormRefusal {
///         expected_slot: EntropySlot::RandomBytes,
///     }),
/// });
/// let clock_err = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::PreEffectFailure,
///     cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::TimestampOutput,
///     }),
/// });
/// let entropy_cause = Aes256GcmAtRestErrorCause::Entropy(entropy_err);
/// let clock_cause = Aes256GcmAtRestErrorCause::Clock(clock_err);
/// let local_cause = Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted;
///
/// // Act
/// let entropy_kind = entropy_cause.kind();
/// let clock_kind = clock_cause.kind();
/// let local_kind = local_cause.kind();
///
/// // Assert
/// assert_eq!(entropy_kind, Aes256GcmAtRestErrorKind::Entropy);
/// assert!(entropy_cause.inner_entropy_error().is_some());
/// assert!(entropy_cause.inner_clock_error().is_none());
/// assert_eq!(clock_kind, Aes256GcmAtRestErrorKind::Clock);
/// assert!(clock_cause.inner_clock_error().is_some());
/// assert!(clock_cause.inner_entropy_error().is_none());
/// assert_eq!(local_kind, Aes256GcmAtRestErrorKind::BlockingCryptoTaskAborted);
/// assert!(local_cause.inner_entropy_error().is_none());
/// assert!(local_cause.inner_clock_error().is_none());
/// ```
#[derive(PartialEq, Eq)]
pub enum Aes256GcmAtRestErrorCause {
    /// Inner `entropy-port` family error preserved unchanged for disposition inspection and nested opaque-source downcasting.
    Entropy(EntropyError),
    /// Inner `clock-port` family error preserved unchanged for disposition inspection and nested opaque-source downcasting.
    Clock(ClockError),
    /// Inner `entropy-port::declaration` error preserved unchanged.
    EntropyDeclaration(EntropyDeclarationError),
    /// Inner `clock-port::declaration` error preserved unchanged.
    ClockDeclaration(ClockDeclarationError),
    /// Adapter pre-run `declaration` error preserved unchanged.
    AdapterDeclaration(Aes256GcmAtRestDeclarationError),
    /// Family `at-rest-cipher-port::declaration` error preserved unchanged.
    PortDeclaration(AtRestCipherDeclarationError),
    /// Upstream `SecretWrapperError` preserved unchanged.
    SecretCustody(SecretWrapperError),
    /// Upstream `SingleUseWrapperError` preserved unchanged.
    SingleUseCustody(SingleUseWrapperError),
    /// Confined private `aes-gcm` AEAD encryption rejection (`CR-07`).
    AeadEncryptionRejected {
        /// Associated-data context form descriptor bound to the rejected encryption.
        context_form: AtRestContextFormDescriptor,
        /// Declared plaintext byte width supplied to the rejected encryption.
        plaintext_byte_length: usize,
    },
    /// Confined private `aes-gcm` AEAD authentication tag or AAD verification failure (`CR-07`).
    AeadAuthenticationFailed {
        /// Associated-data context form descriptor bound to the failed decryption.
        context_form: AtRestContextFormDescriptor,
        /// `ciphertext || tag` byte width rejected by authentication verification.
        ciphertext_and_tag_byte_length: usize,
    },
    /// Holder-managed wrapping-key slot table reached `max_managed_key_slots` (`CR-07`).
    ManagedKeySlotCapacityExhausted {
        /// Active managed wrapping-key slot count at refusal time.
        active_slots: usize,
        /// Admitted maximum managed wrapping-key slot capacity.
        max_managed_key_slots: usize,
    },
    /// Holder-managed wrapping-key slot is absent or already erased (`CR-07`).
    ManagedKeySlotUnavailable {
        /// Associated-data context form descriptor requesting the unavailable slot.
        context_form: AtRestContextFormDescriptor,
    },
    /// Holder-managed wrapping-key slot context binding disagreed with the active operation (`CR-07`, `IW-05`).
    KeySlotBindingMismatch {
        /// Expected associated-data context form bound to the wrapping-key slot.
        expected_context_form: AtRestContextFormDescriptor,
        /// Actual associated-data context form presented by the caller.
        actual_context_form: AtRestContextFormDescriptor,
    },
    /// Decrypted plaintext byte length disagreed with the declared plaintext byte width (`CR-07`).
    CiphertextPayloadSizeMismatch {
        /// Expected plaintext byte width declared by the custody form.
        expected_plaintext_bytes: usize,
        /// Actual plaintext byte width produced by authenticated decryption.
        decrypted_plaintext_bytes: usize,
    },
    /// Operational call deadline expired before completion.
    CallDeadlineExceeded {
        /// Admitted operational call deadline in milliseconds.
        call_deadline_millis: u64,
        /// Observed elapsed monotonic duration in milliseconds.
        elapsed_millis: u64,
    },
    /// Private `tokio` blocking cryptographic task aborted or was cancelled without leaking runtime error types.
    BlockingCryptoTaskAborted,
    /// Inner `entropy-port` draw produced a byte length differing from the requested width (`CR-07`).
    UnexpectedEntropyDrawLength {
        /// Expected entropy draw byte width.
        expected_bytes: usize,
        /// Actual entropy draw byte width returned by `entropy-port`.
        actual_bytes: usize,
    },
    /// Inner `entropy-port` draw produced an all-zero byte buffer (`CR-07`).
    AllZeroEntropyOutput {
        /// Byte width of the rejected all-zero draw.
        draw_bytes: usize,
    },
    /// Inner `clock-port` monotonic sample regressed below the call's start sample (`CR-07`).
    NonMonotonicClockSample {
        /// Monotonic millisecond reading observed at call start.
        started_monotonic_millis: u64,
        /// Regressed monotonic millisecond reading observed later during the call.
        observed_monotonic_millis: u64,
    },
}

/// Move-only typed failure payload partitioning pre-effect recoverable-input eligibility from post-effect and ambiguous dispositions.
pub enum Aes256GcmAtRestFailure {
    /// Pre-effect failure or value refusal admitting optional unconsumed [`AtRestRecoverableInput`] recovery.
    PreEffect {
        /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: AtRestPreEffectDisposition,
        /// Closed uniquely owned member error cause.
        cause: Aes256GcmAtRestErrorCause,
        /// Optional unconsumed secret and/or move-only single-use custody wrappers.
        recoverable_input: Option<AtRestRecoverableInput>,
    },
    /// Settled post-effect or ambiguous in-flight failure carrying zero recoverable inputs by construction.
    SettledOrAmbiguous {
        /// Narrowed post-effect disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: AtRestPostEffectDisposition,
        /// Closed uniquely owned member error cause.
        cause: Aes256GcmAtRestErrorCause,
    },
}

/// Move-only constructor parameters consumed by infallible [`Aes256GcmAtRestError::new`].
pub struct Aes256GcmAtRestErrorNewParams {
    /// Cohesive `at-rest-cipher-port` operation being executed (`Seal`, `Open`, or `Erase`).
    pub operation: AtRestCipherOperation,
    /// Partitioned pre-effect or post-effect failure payload.
    pub failure: Aes256GcmAtRestFailure,
}

/// Move-only split record returned by [`Aes256GcmAtRestError::split_unconsumed_input`].
pub struct Aes256GcmAtRestErrorSplit {
    /// Stripped [`Aes256GcmAtRestError`] preserving `operation`, `disposition`, and `cause` with `recoverable_input: None`.
    pub error: Aes256GcmAtRestError,
    /// Extracted unconsumed secret and/or move-only single-use custody wrappers, if any were held.
    pub unconsumed_input: Option<AtRestRecoverableInput>,
}

pub(super) enum Aes256GcmAtRestErrorState {
    PreEffect {
        disposition: AtRestPreEffectDisposition,
        recoverable_input: Option<Box<AtRestRecoverableInput>>,
    },
    SettledOrAmbiguous {
        disposition: AtRestPostEffectDisposition,
    },
}

/// Uniquely owned thread-safe member error for `adapter-at-rest-cipher-aes-gcm` preserving inner `EntropyError` and `ClockError` causes and unconsumed `AtRestRecoverableInput` wrappers (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-NEW-PRE-EFFECT, BRANCH-ERROR-INSPECT-METADATA-AND-INNER-CAUSES, BRANCH-ERROR-INSPECT-RECOVERABLE-PRESENT, BRANCH-ERROR-INTO-FAMILY-PRE-EFFECT, BRANCH-ERROR-STD-SOURCE-UPSTREAM
/// // Contract: Aes256GcmAtRestError::new preserves an inner EntropyError and unconsumed single-use AtRestRecoverableInput, and into_family_error moves the wrapper onto AtRestCipherError while keeping Aes256GcmAtRestError and its EntropyError source downcastable.
/// // Arrange: an EntropyError cause and a SingleUseWrapper inside AtRestRecoverableInput::CustodySubject under PreEffectFailure on Seal.
/// // Act: construct Aes256GcmAtRestError::new, inspect recoverable-input and inner_entropy_error flags, convert via into_family_error, split the family error, and downcast to Aes256GcmAtRestError.
/// // Assert: pre-conversion inspectors report present single-use recoverable input and inner EntropyError, the split AtRestCipherError preserves Seal/PreEffectFailure/Aes256Gcm and recovers the single-use wrapper, and the downcast Aes256GcmAtRestError is stripped of recoverable input while preserving its EntropyError cause and Error::source.
/// use std::error::Error;
///
/// use adapter_at_rest_cipher_aes_gcm::error::{
///     Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorKind,
///     Aes256GcmAtRestErrorNewParams, Aes256GcmAtRestFailure,
/// };
/// use at_rest_cipher_port::declaration::{
///     AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodySubject, AtRestRecoverableInput,
/// };
/// use at_rest_cipher_port::error::{AtRestCipherDisposition, AtRestPreEffectDisposition};
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyErrorCause, EntropyErrorConstructorParams,
///     EntropyRefusalDetail, EntropySlot,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: 32,
/// };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: vec![0x5A_u8; 32],
/// })
/// .expect("32-byte wrapping key satisfies SecretWrapper bounds");
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///     material: SingleUseMaterial::Secret(secret),
/// })
/// .expect("secret-backed single-use wrapper satisfies bounds");
/// let entropy_err = EntropyError::new(EntropyErrorConstructorParams {
///     disposition: EntropyDisposition::PreEffectFailure,
///     cause: EntropyErrorCause::RefusalDetail(EntropyRefusalDetail::ReceiptFormRefusal {
///         expected_slot: EntropySlot::RandomBytes,
///     }),
/// });
/// let adapter_err = Aes256GcmAtRestError::new(Aes256GcmAtRestErrorNewParams {
///     operation: AtRestCipherOperation::Seal,
///     failure: Aes256GcmAtRestFailure::PreEffect {
///         disposition: AtRestPreEffectDisposition::PreEffectFailure,
///         cause: Aes256GcmAtRestErrorCause::Entropy(entropy_err),
///         recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
///             AtRestCustodySubject::SingleUseBuffer(single_use),
///         )),
///     },
/// });
///
/// // Act
/// let had_recoverable = adapter_err.has_recoverable_input();
/// let had_single_use = adapter_err.has_single_use_recoverable_subject();
/// let had_descriptors = adapter_err.recoverable_input_descriptors().is_some();
/// let had_inner_entropy = adapter_err.inner_entropy_error().is_some();
/// let family_err = adapter_err.into_family_error();
/// let split = family_err.split_unconsumed_input();
/// let downcast = split
///     .error
///     .downcast_member_source::<Aes256GcmAtRestError>()
///     .expect("AtRestCipherError retains downcastable Aes256GcmAtRestError");
///
/// // Assert
/// assert!(had_recoverable);
/// assert!(had_single_use);
/// assert!(had_descriptors);
/// assert!(had_inner_entropy);
/// assert_eq!(split.error.operation(), AtRestCipherOperation::Seal);
/// assert_eq!(
///     split.error.disposition(),
///     AtRestCipherDisposition::PreEffectFailure
/// );
/// assert_eq!(
///     split.error.source_member_identifier(),
///     Some(AtRestCipherIdentifier::Aes256Gcm)
/// );
/// assert_eq!(downcast.cause_kind(), Aes256GcmAtRestErrorKind::Entropy);
/// assert!(!downcast.has_recoverable_input());
/// assert!(downcast.inner_entropy_error().is_some());
/// assert!(
///     downcast
///         .source()
///         .and_then(|src| src.downcast_ref::<EntropyError>())
///         .is_some()
/// );
/// assert!(split.unconsumed_input.is_some());
/// ```
pub struct Aes256GcmAtRestError {
    pub(super) operation: AtRestCipherOperation,
    pub(super) cause: Aes256GcmAtRestErrorCause,
    pub(super) state: Aes256GcmAtRestErrorState,
}
