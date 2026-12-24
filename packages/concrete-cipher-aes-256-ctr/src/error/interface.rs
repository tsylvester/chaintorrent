//! Stack-size bound constant, closed member error classifier, secret-free refusal reason enum,
//! constructor/decomposition carriers, and uniquely owned pointer-sized `Aes256CtrError` for
//! [`super`] (`CR-01`, `CR-07`).

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use cipher_port::declaration::{CipherDeclarationError, CipherInputSlot, CipherOperation};
use cipher_port::error::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason, CipherReceiptRefusalReason,
    CipherRecoveredSingleUseInputs,
};

/// Explicit upper bound in bytes on `std::mem::size_of::<Aes256CtrError>()` (`64` bytes),
/// satisfied by pointer-sized uniquely owned `Box<Aes256CtrErrorInner>` storage so every
/// `Result<T, Aes256CtrError>` avoids `clippy::result_large_err` while holding counter-window,
/// declaration-error, and move-only single-use recovery payloads off the stack (`CR-01`, `CR-07`).
pub const AES_256_CTR_ERROR_MAX_STACK_BYTES: usize = 64;

/// Closed-set member error classifier for [`Aes256CtrErrorReason`] and [`Aes256CtrError`]
/// (`CR-01`, `CR-07`).
///
/// Declares zero numeric error codes so direct workspace instrumentation renders typed lowercase
/// snake-case identifiers without text parsing or `Debug` formatting.
///
/// # Examples
///
/// ```
/// // Covers: CR-01, CR-07, BRANCH-ERROR-KIND-ORDER-AND-SPELLING
/// // Contract: Aes256CtrErrorKind maps all nine closed variants to distinct lowercase snake-case spellings and Display output and orders strictly ascending across ALL matching BTreeSet iteration order.
/// // Arrange: collect Aes256CtrErrorKind::ALL in reverse into a BTreeSet.
/// // Act: inspect BTreeSet order, name(), and Display output across all nine variants.
/// // Assert: BTreeSet reproduces ALL in declaration order and every variant maps to its exact distinct snake-case spelling and Display text.
/// use std::collections::BTreeSet;
/// use concrete_cipher_aes_256_ctr::error::Aes256CtrErrorKind;
///
/// // Arrange
/// let reversed: BTreeSet<Aes256CtrErrorKind> =
///     Aes256CtrErrorKind::ALL.into_iter().rev().collect();
///
/// // Act
/// let ordered: Vec<Aes256CtrErrorKind> = reversed.into_iter().collect();
/// let names: Vec<&'static str> = ordered.iter().copied().map(Aes256CtrErrorKind::name).collect();
/// let rendered: Vec<String> = ordered.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &Aes256CtrErrorKind::ALL);
/// assert_eq!(
///     names,
///     vec![
///         "counter_overflow",
///         "alignment_refusal",
///         "receipt_refusal",
///         "cipher_declaration",
///         "secret_wrapper",
///         "single_use_wrapper",
///         "key_length_mismatch",
///         "iv_length_mismatch",
///         "keystream_exhausted",
///     ]
/// );
/// assert_eq!(
///     rendered,
///     names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aes256CtrErrorKind {
    /// Checked `64`-bit block-counter wraparound, `2^68` extent overflow, out-of-window block
    /// offset, or checked arithmetic overflow.
    CounterOverflow,
    /// `16`-byte block-alignment violation, piece-group boundary overrun, `96/32` layout refusal,
    /// slice length violation, or counter-window disagreement.
    AlignmentRefusal,
    /// Slot form-descriptor, operation/custody, suite, cross-slot, key-custody metadata,
    /// single-use IV form, or upstream receipt-decoder refusal.
    ReceiptRefusal,
    /// Intact upstream [`CipherDeclarationError`] raised outside classified overflow/alignment
    /// checks.
    CipherDeclaration,
    /// Intact upstream [`SecretWrapperError`] raised during memory-only piece-group key custody.
    SecretWrapper,
    /// Intact upstream [`SingleUseWrapperError`] raised during single-use key or IV custody.
    SingleUseWrapper,
    /// Decoded `MemoryOnly` piece-group key byte length disagreed with `AES_256_CTR_KEY_BYTES`.
    KeyLengthMismatch,
    /// Decoded initialization-vector byte length disagreed with `AES_256_CTR_IV_BYTES`.
    IvLengthMismatch,
    /// Private `AES-256-CTR` keystream application refused due to `64`-bit counter exhaustion.
    KeystreamExhausted,
}

/// Secret-free, vendor-free member error reason for [`Aes256CtrError`] (`CR-01`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, CR-07, BRANCH-REASON-KIND-PROJECTION, BRANCH-REASON-SOURCE-UPSTREAM, BRANCH-REASON-SOURCE-DIRECT-NONE, BRANCH-REASON-DISPLAY-SECRET-FREE
/// // Contract: Aes256CtrErrorReason projects each variant 1:1 onto Aes256CtrErrorKind, exposes intact upstream Error sources on upstream variants while returning None on direct refusals, and formats secret-free Display text.
/// // Arrange: one upstream SecretWrapper reason and one direct KeystreamExhausted reason.
/// // Act: query kind(), source(), and Display on both reasons.
/// // Assert: kind() matches SecretWrapper and KeystreamExhausted, SecretWrapper downcasts source() to SecretWrapperError::EmptyDigestKey, KeystreamExhausted returns None source(), and Display names the non-secret failure facts.
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use cipher_port::declaration::CipherOperation;
/// use concrete_cipher_aes_256_ctr::error::{Aes256CtrErrorKind, Aes256CtrErrorReason};
///
/// // Arrange
/// let upstream_reason = Aes256CtrErrorReason::SecretWrapper(SecretWrapperError::EmptyDigestKey);
/// let direct_reason = Aes256CtrErrorReason::KeystreamExhausted {
///     operation: CipherOperation::Encrypt,
///     starting_block_index: u64::MAX,
///     slice_byte_length: 16,
/// };
///
/// // Act
/// let upstream_kind = upstream_reason.kind();
/// let upstream_source = upstream_reason
///     .source()
///     .and_then(|src| src.downcast_ref::<SecretWrapperError>())
///     .copied();
/// let direct_kind = direct_reason.kind();
/// let direct_source = direct_reason.source();
/// let direct_text = direct_reason.to_string();
///
/// // Assert
/// assert_eq!(upstream_kind, Aes256CtrErrorKind::SecretWrapper);
/// assert_eq!(upstream_source, Some(SecretWrapperError::EmptyDigestKey));
/// assert_eq!(direct_kind, Aes256CtrErrorKind::KeystreamExhausted);
/// assert!(direct_source.is_none());
/// assert!(direct_text.contains("encrypt"));
/// assert!(direct_text.contains("16"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aes256CtrErrorReason {
    /// Checked `64`-bit block-counter wraparound, `2^68` addressable-byte extent overflow,
    /// out-of-window block offset, or checked arithmetic overflow (`CR-01`).
    CounterOverflow(CipherCounterOverflowReason),
    /// `16`-byte block-alignment violation, single-key piece-group boundary overrun,
    /// `CounterLayout::NinetySixIvThirtyTwo` refusal, slice bound refusal, or counter-window
    /// disagreement (`CR-01`).
    AlignmentRefusal(CipherAlignmentRefusalReason),
    /// Slot form-descriptor, operation/custody, suite, cross-slot, key-custody metadata,
    /// single-use IV form, or upstream receipt-decoder refusal (`CR-01`, `CR-07`).
    ReceiptRefusal {
        /// Named cipher input slot whose receipt failed conformance.
        slot: CipherInputSlot,
        /// Closed receipt-refusal reason carried unchanged from [`cipher_port::error`].
        reason: CipherReceiptRefusalReason,
    },
    /// Intact upstream [`CipherDeclarationError`] surfaced unchanged via `Error::source` (`CR-01`).
    CipherDeclaration(CipherDeclarationError),
    /// Intact upstream [`SecretWrapperError`] surfaced unchanged via `Error::source` (`CR-07`).
    SecretWrapper(SecretWrapperError),
    /// Intact upstream [`SingleUseWrapperError`] surfaced unchanged via `Error::source` (`CR-07`).
    SingleUseWrapper(SingleUseWrapperError),
    /// Decoded `MemoryOnly` `PieceGroupKey` byte length differed from `AES_256_CTR_KEY_BYTES`
    /// (`32` bytes) with zero vendor error leakage and zero raw key bytes (`CR-01`, `CR-07`).
    KeyLengthMismatch {
        /// Expected key byte length (`32`).
        expected_bytes: usize,
        /// Actual decoded key byte length.
        actual_bytes: usize,
    },
    /// Decoded initialization-vector byte length differed from `AES_256_CTR_IV_BYTES` (`8` bytes)
    /// with zero vendor error leakage (`CR-01`).
    IvLengthMismatch {
        /// Expected initialization-vector byte length (`8`).
        expected_bytes: usize,
        /// Actual decoded initialization-vector byte length.
        actual_bytes: usize,
    },
    /// Private `AES-256-CTR` keystream application refused because the `64`-bit block counter
    /// stream reached exhaustion, confining the private RustCrypto `ctr` error locally (`CR-01`,
    /// `CR-07`).
    KeystreamExhausted {
        /// Requested cipher operation (`Encrypt` or `Decrypt`).
        operation: CipherOperation,
        /// Starting `16`-byte block counter index for the refused slice.
        starting_block_index: u64,
        /// Non-secret byte length of the refused slice.
        slice_byte_length: u32,
    },
}

/// Move-only input bundle for [`Aes256CtrError::new`] (`CR-01`, `CR-07`).
#[derive(Debug)]
pub struct Aes256CtrErrorConstructorParams {
    /// Secret-free member refusal reason.
    pub reason: Aes256CtrErrorReason,
    /// Unconsumed move-only single-use piece-group key and initialization-vector inputs recovered
    /// ahead of any irreversible effect.
    pub unconsumed_inputs: CipherRecoveredSingleUseInputs,
}

/// Move-only input bundle for total declaration-error classification via
/// [`Aes256CtrError::from_declaration_error`] (`CR-01`, `CR-07`).
#[derive(Debug)]
pub struct Aes256CtrDeclarationErrorParams {
    /// Upstream [`CipherDeclarationError`] classified exhaustively with zero wildcard arms.
    pub error: CipherDeclarationError,
    /// Unconsumed move-only single-use inputs preserved intact across classification.
    pub unconsumed_inputs: CipherRecoveredSingleUseInputs,
}

/// Move-only owned decomposition returned by [`Aes256CtrError::into_parts`] (`CR-01`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Aes256CtrErrorParts {
    /// Secret-free member refusal reason.
    pub reason: Aes256CtrErrorReason,
    /// Unconsumed move-only single-use piece-group key and initialization-vector inputs.
    pub unconsumed_inputs: CipherRecoveredSingleUseInputs,
}

pub(super) struct Aes256CtrErrorInner {
    pub(super) reason: Aes256CtrErrorReason,
    pub(super) unconsumed_inputs: CipherRecoveredSingleUseInputs,
}

/// Pointer-sized uniquely owned secret-free thread-safe concrete member error for
/// `CipherIdentifier::Aes256Ctr` (`CR-01`, `CR-07`).
///
/// Stores its payload behind a uniquely owned `Box<Aes256CtrErrorInner>` so
/// `std::mem::size_of::<Aes256CtrError>() == std::mem::size_of::<usize>() <= AES_256_CTR_ERROR_MAX_STACK_BYTES`,
/// keeping every `Result<T, Aes256CtrError>` compact without `Arc` or `Rc` sharing.
///
/// # Examples
///
/// ```
/// // Covers: CR-01, CR-07, BRANCH-ERROR-CONSTRUCT-WITH-RECOVERY, BRANCH-ERROR-CONSTRUCT-FROM-REASON, BRANCH-ERROR-INSPECT-ACCESSORS, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS, BRANCH-ERROR-DECOMPOSE-INTO-PARTS, BRANCH-ERROR-EQUALITY-DESCRIPTOR-ONLY, BRANCH-ERROR-SOURCE-AND-SECRET-FREE-DIAGNOSTICS
/// // Contract: Aes256CtrError stores payload behind a pointer-sized box, inspects fixed member/disposition/reason/recovery metadata, compares by reason and slot descriptors, formats secret-free diagnostics, and moves unconsumed single-use inputs intact via into_unconsumed_single_use_inputs and into_parts.
/// // Arrange: a valid 64-bit SingleUseCipherIvProduct and an Aes256CtrErrorReason::KeyLengthMismatch reason.
/// // Act: construct via Aes256CtrError::new and Aes256CtrError::from_reason, inspect accessors/size_of/Debug/Display/Error::source/PartialEq, and consume via into_unconsumed_single_use_inputs and into_parts.
/// // Assert: stack size equals size_of::<usize>() <= AES_256_CTR_ERROR_MAX_STACK_BYTES, accessors report Aes256Ctr/ValueRefusal/KeyLengthMismatch and SixtyFourBit IV presence, Error::source returns None, equality distinguishes slot presence, Debug and Display include "aes_256_ctr" while omitting raw IV bytes ("CTR_IV64"), bare.into_parts returns the reason with empty unconsumed_inputs, and into_unconsumed_single_use_inputs preserves the single-use IV intact.
/// use std::error::Error;
/// use cipher_port::declaration::{
///     CipherIdentifier, CipherIvFormDescriptor, CipherIvView, SingleUseCipherIvProduct,
///     SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{CipherDisposition, CipherRecoveredSingleUseInputs};
/// use concrete_cipher_aes_256_ctr::error::{
///     AES_256_CTR_ERROR_MAX_STACK_BYTES, Aes256CtrError, Aes256CtrErrorConstructorParams,
///     Aes256CtrErrorKind, Aes256CtrErrorReason,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: b"CTR_IV64",
/// })?;
/// let single_use_iv = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: CipherIvView {
///         deployment_id,
///         initialization_vector: iv,
///     },
/// })?;
/// let reason = Aes256CtrErrorReason::KeyLengthMismatch {
///     expected_bytes: 32,
///     actual_bytes: 16,
/// };
///
/// // Act
/// let error = Aes256CtrError::new(Aes256CtrErrorConstructorParams {
///     reason: reason.clone(),
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: None,
///         initialization_vector: Some(single_use_iv),
///     },
/// });
/// let bare = Aes256CtrError::from_reason(reason.clone());
/// let rendered_debug = format!("{error:?}");
/// let rendered_display = error.to_string();
/// let error_source_is_none = error.source().is_none();
/// let differs_by_slot_presence = error != bare;
/// let parts = bare.into_parts();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<Aes256CtrError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert!(std::mem::size_of::<Aes256CtrError>() <= AES_256_CTR_ERROR_MAX_STACK_BYTES);
/// assert_eq!(error.member(), CipherIdentifier::Aes256Ctr);
/// assert_eq!(error.disposition(), CipherDisposition::ValueRefusal);
/// assert_eq!(error.kind(), Aes256CtrErrorKind::KeyLengthMismatch);
/// assert_eq!(error.reason(), &reason);
/// assert!(error.has_unconsumed_single_use_inputs());
/// assert!(!error.has_unconsumed_piece_group_key());
/// assert!(error.has_unconsumed_initialization_vector());
/// assert_eq!(
///     error.unconsumed_initialization_vector_form(),
///     Some(CipherIvFormDescriptor::SixtyFourBit)
/// );
/// assert!(error_source_is_none);
/// assert!(differs_by_slot_presence);
/// assert!(rendered_debug.contains("aes_256_ctr"));
/// assert!(rendered_display.contains("aes_256_ctr"));
/// assert!(!rendered_debug.contains("CTR_IV64"));
/// assert!(!rendered_display.contains("CTR_IV64"));
/// assert_eq!(parts.reason, reason);
/// assert!(parts.unconsumed_inputs.is_empty());
/// let recovered = error.into_unconsumed_single_use_inputs();
/// assert!(recovered.has_initialization_vector());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CR-01, CR-07, BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW, BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL, BRANCH-CLASSIFY-DECLARATION-WRAPPER-CALLEES, BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM, BRANCH-LIFT-INTO-CIPHER-ERROR
/// // Contract: Aes256CtrError::from_declaration_error classifies counter-overflow, alignment, wrapper-callee, and remaining declaration errors while preserving single-use inputs, and into_cipher_error lifts losslessly into CipherError for opaque downcast and single-use recovery.
/// // Arrange: four CipherDeclarationError variants across each classification arm plus a 64-bit SingleUseCipherIvProduct.
/// // Act: classify each via Aes256CtrError::from_declaration_error and lift the overflow error into CipherError via into_cipher_error.
/// // Assert: each classified error carries the exact Aes256CtrErrorKind, lifted CipherError has ValueRefusal disposition, Aes256Ctr member_identifier, downcasts via downcast_member_source_ref and Error::source to Aes256CtrError::from_reason, and recovers the single-use IV intact.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use cipher_port::declaration::{
///     CipherDeclarationError, CipherIdentifier, CipherIvFormDescriptor, CipherIvView,
///     SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{
///     CipherCounterOverflowReason, CipherDisposition, CipherRecoveredSingleUseInputs,
/// };
/// use concrete_cipher_aes_256_ctr::error::{
///     Aes256CtrDeclarationErrorParams, Aes256CtrError, Aes256CtrErrorKind, Aes256CtrErrorReason,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: b"LIFTIV64",
/// })?;
/// let single_use_iv = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: CipherIvView {
///         deployment_id,
///         initialization_vector: iv,
///     },
/// })?;
///
/// // Act
/// let overflow_err = Aes256CtrError::from_declaration_error(Aes256CtrDeclarationErrorParams {
///     error: CipherDeclarationError::CounterBlockOverflow {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         starting_block_index: u64::MAX,
///         block_count: 1,
///     },
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: None,
///         initialization_vector: Some(single_use_iv),
///     },
/// });
/// let alignment_err = Aes256CtrError::from_declaration_error(Aes256CtrDeclarationErrorParams {
///     error: CipherDeclarationError::EmptySlicePayload,
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: None,
///         initialization_vector: None,
///     },
/// });
/// let wrapper_err = Aes256CtrError::from_declaration_error(Aes256CtrDeclarationErrorParams {
///     error: CipherDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: None,
///         initialization_vector: None,
///     },
/// });
/// let intact_err = Aes256CtrError::from_declaration_error(Aes256CtrDeclarationErrorParams {
///     error: CipherDeclarationError::EmptyProductEncoding,
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: None,
///         initialization_vector: None,
///     },
/// });
/// let expected_reason = Aes256CtrErrorReason::CounterOverflow(
///     CipherCounterOverflowReason::BlockCounterWraparound {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         starting_block_index: u64::MAX,
///         block_count: 1,
///     },
/// );
/// let lifted = overflow_err.into_cipher_error();
///
/// // Assert
/// assert_eq!(alignment_err.kind(), Aes256CtrErrorKind::AlignmentRefusal);
/// assert_eq!(wrapper_err.kind(), Aes256CtrErrorKind::SecretWrapper);
/// assert_eq!(intact_err.kind(), Aes256CtrErrorKind::CipherDeclaration);
/// assert_eq!(lifted.disposition(), CipherDisposition::ValueRefusal);
/// assert_eq!(lifted.member_identifier(), Some(CipherIdentifier::Aes256Ctr));
/// let expected_member = Aes256CtrError::from_reason(expected_reason);
/// assert_eq!(
///     lifted.downcast_member_source_ref::<Aes256CtrError>(),
///     Some(&expected_member)
/// );
/// assert_eq!(
///     lifted
///         .source()
///         .and_then(|src| src.downcast_ref::<Aes256CtrError>()),
///     Some(&expected_member)
/// );
/// let recovered = lifted.into_unconsumed_single_use_inputs();
/// assert_eq!(
///     recovered.initialization_vector_form(),
///     Some(CipherIvFormDescriptor::SixtyFourBit)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Aes256CtrError {
    pub(super) inner: Box<Aes256CtrErrorInner>,
}
