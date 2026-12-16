//! Closed bounded form descriptors, typed views, constructor and decode parameters, return aliases, and owned
//! single-family boundary product wrappers for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use super::interface::{
    HashingByteInputRole, HashingDeclarationError, HashingSingleUseEncodeError,
};

pub use super::interface_output_products::{
    DecodeHashingBytes64DigestParams, DecodeHashingBytes64DigestReturn,
    DecodeHashingBytes64DigestSuccessReturn, DecodeHashingCustodyAuditOutcomeParams,
    DecodeHashingCustodyAuditOutcomeReturn, DecodeHashingCustodyAuditOutcomeSuccessReturn,
    DecodeHashingSecretXofOutputParams, DecodeHashingSecretXofOutputReturn,
    DecodeHashingSecretXofOutputSuccessReturn, DecodeHashingXofOutputParams,
    DecodeHashingXofOutputReturn, DecodeHashingXofOutputSuccessReturn, HashingBytes64DigestForm,
    HashingBytes64DigestProduct, HashingBytes64DigestProductConstructorParams,
    HashingBytes64DigestProductTryNewReturn, HashingBytes64DigestView,
    HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams,
    HashingCustodyAuditOutcomeProductTryNewReturn, HashingCustodyAuditOutcomeView,
    HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputProductTryNewReturn,
    HashingSecretXofOutputView, HashingXofOutputForm, HashingXofOutputProduct,
    HashingXofOutputProductConstructorParams, HashingXofOutputProductTryNewReturn,
    HashingXofOutputView,
};

/// Closed bounded form descriptor for [`HashingByteInputProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingByteInputForm {
    /// Closed byte-only payload role classification.
    pub input_role: HashingByteInputRole,
    /// Static pre-run maximum admissible payload byte ceiling (`<= MAX_HASHING_PUBLIC_INPUT_BYTES`).
    pub max_payload_bytes: u32,
}

/// Typed view projected from or encoded into [`HashingByteInputProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingByteInputView {
    /// Closed byte-only payload role matching [`HashingByteInputForm::input_role`].
    pub input_role: HashingByteInputRole,
    /// Raw byte payload bounded by `form.max_payload_bytes`.
    pub payload_bytes: Vec<u8>,
}

/// Constructor parameters for [`HashingByteInputProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingByteInputProductConstructorParams {
    /// Emitted closed byte-input form descriptor.
    pub form: HashingByteInputForm,
    /// Typed byte-input view matching `form`.
    pub view: HashingByteInputView,
}

/// Receipt-decoding parameters for [`HashingByteInputProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingByteInputParams {
    /// Expected closed byte-input form descriptor accepted by the consumer.
    pub accepted_form: HashingByteInputForm,
}

/// Success return carrying the validated [`HashingByteInputView`] decoded from [`HashingByteInputProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeHashingByteInputSuccessReturn {
    /// Validated typed view matching `accepted_form`.
    pub view: HashingByteInputView,
}

/// Owned single-family boundary product wrapper for bounded public byte inputs.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, PR-02, BRANCH-BYTE-INPUT-ENCODE-SUCCESS, BRANCH-BYTE-INPUT-DECODE-SUCCESS
/// // Contract: HashingByteInputProduct::try_new and decode_receipt round-trip a bounded byte payload under its static form ceiling.
/// // Arrange: AsServedPlaintext form with max_payload_bytes 1024 and a 5-byte payload view.
/// // Act: encode via try_new and decode via decode_receipt.
/// // Assert: product.form() equals the static form and decoded view equals the original byte payload view.
/// use hashing_port::declaration::{
///     DecodeHashingByteInputParams, HashingByteInputForm, HashingByteInputProduct,
///     HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
///     HashingDeclarationError,
/// };
///
/// // Arrange
/// let form = HashingByteInputForm {
///     input_role: HashingByteInputRole::AsServedPlaintext,
///     max_payload_bytes: 1_024,
/// };
/// let view = HashingByteInputView {
///     input_role: HashingByteInputRole::AsServedPlaintext,
///     payload_bytes: vec![0x10, 0x20, 0x30, 0x40, 0x50],
/// };
///
/// // Act
/// let product = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
///     form,
///     view: view.clone(),
/// })?;
/// let decoded = product.decode_receipt(DecodeHashingByteInputParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(product.form(), form);
/// assert_eq!(decoded.view, view);
/// # Ok::<(), HashingDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingByteInputProduct {
    pub(super) form: HashingByteInputForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`HashingSecretInputProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingSecretInputForm {
    /// Closed secret form descriptor (`declared_byte_length` in `1..=MAX_HASHING_SECRET_INPUT_BYTES`).
    pub secret_form: SecretFormDescriptor,
}

/// Typed view holding a [`SecretWrapper`] for [`HashingSecretInputProduct`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingSecretInputView {
    /// Secret byte payload wrapped in zeroize-on-drop custody matching `form.secret_form`.
    pub secret_bytes: SecretWrapper,
}

/// Constructor parameters for [`HashingSecretInputProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingSecretInputProductConstructorParams {
    /// Emitted closed secret-input form descriptor.
    pub form: HashingSecretInputForm,
    /// Typed secret-wrapped view matching `form`.
    pub view: HashingSecretInputView,
}

/// Receipt-decoding parameters for [`HashingSecretInputProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingSecretInputParams {
    /// Expected closed secret-input form descriptor accepted by the consumer.
    pub accepted_form: HashingSecretInputForm,
}

/// Success return carrying the validated [`HashingSecretInputView`] decoded from [`HashingSecretInputProduct`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeHashingSecretInputSuccessReturn {
    /// Decoded secret-wrapped typed view matching `accepted_form`.
    pub view: HashingSecretInputView,
}

/// Owned single-family boundary product wrapper storing its `V1` canonical frame inside a private [`SecretWrapper`].
#[derive(Clone)]
pub struct HashingSecretInputProduct {
    pub(super) form: HashingSecretInputForm,
    pub(super) encoded_secret: SecretWrapper,
}

/// Closed bounded form descriptor for [`HashingSingleUseInputProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingSingleUseInputForm {
    /// Closed single-use form descriptor (`declared_byte_length` in `1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES`).
    pub single_use_form: SingleUseFormDescriptor,
}

/// Move-only constructor view moving [`SingleUseWrapper`] custody into [`HashingSingleUseInputProduct::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingSingleUseInputView {
    /// Move-only single-use input wrapper.
    pub single_use_input: SingleUseWrapper,
}

/// Non-consuming borrowed receipt view returned by [`HashingSingleUseInputProduct::decode_receipt`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingSingleUseBorrowedView<'a> {
    /// Validated closed single-use form descriptor matching `accepted_form`.
    pub single_use_form: SingleUseFormDescriptor,
    /// Borrowed reference to the unconsumed [`SingleUseWrapper`].
    pub single_use_input: &'a SingleUseWrapper,
}

/// Constructor parameters for [`HashingSingleUseInputProduct::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingSingleUseInputProductConstructorParams {
    /// Emitted closed single-use input form descriptor.
    pub form: HashingSingleUseInputForm,
    /// Move-only typed view holding the [`SingleUseWrapper`].
    pub view: HashingSingleUseInputView,
}

/// Receipt-decoding parameters for [`HashingSingleUseInputProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingSingleUseInputParams {
    /// Expected closed single-use input form descriptor accepted by the consumer.
    pub accepted_form: HashingSingleUseInputForm,
}

/// Non-consuming borrowed receipt decode outcome for [`HashingSingleUseInputProduct::decode_receipt`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeHashingSingleUseInputSuccessReturn<'a> {
    /// Borrowed receipt view leaving single-use custody unconsumed.
    pub view: HashingSingleUseBorrowedView<'a>,
}

/// Move-only single-family boundary product wrapper pairing a `V1` canonical header beside an unconsumed [`SingleUseWrapper`].
///
/// # Examples
///
/// ```
/// // Covers: CR-11, BRANCH-SINGLE-USE-INPUT-ENCODE-SUCCESS, BRANCH-SINGLE-USE-INPUT-DECODE-BORROW-SUCCESS, BRANCH-SINGLE-USE-INPUT-COMMIT-AND-MOVE-RECOVERY
/// // Contract: HashingSingleUseInputProduct borrows unconsumed SingleUseWrapper custody during decode_receipt and commits once upon output emission.
/// // Arrange: 4-byte Unscoped EntropyDraw SingleUseWrapper and matching HashingSingleUseInputForm.
/// // Act: encode HashingSingleUseInputProduct, borrow via decode_receipt, then consume via commit_for_output_emission.
/// // Assert: borrowed view matches single_use_form without consuming custody, and commit_for_output_emission emits an OutputEmission receipt.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use hashing_port::declaration::{
///     DecodeHashingSingleUseInputParams, HashingSingleUseInputForm,
///     HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
///     HashingSingleUseInputView,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 4,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
///         },
///     )?),
/// })?;
/// let form = HashingSingleUseInputForm { single_use_form };
///
/// // Act
/// let product = HashingSingleUseInputProduct::try_new(
///     HashingSingleUseInputProductConstructorParams {
///         form,
///         view: HashingSingleUseInputView {
///             single_use_input: wrapper,
///         },
///     },
/// )?;
/// let borrowed_form = product
///     .decode_receipt(DecodeHashingSingleUseInputParams {
///         accepted_form: form,
///     })?
///     .view
///     .single_use_form;
/// let receipt = product
///     .commit_for_output_emission()
///     .map_err(|err| err.reason)?;
///
/// // Assert
/// assert_eq!(borrowed_form, single_use_form);
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct HashingSingleUseInputProduct {
    pub(super) form: HashingSingleUseInputForm,
    pub(super) header_bytes: Vec<u8>,
    pub(super) custodied_wrapper: SingleUseWrapper,
}

/// Closed bounded form descriptor for [`HashingSliceRangeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingSliceRangeForm {
    /// Static upper bound on requested slice byte length (`<= MAX_VERIFIED_SLICE_BYTES`).
    pub max_slice_bytes: u32,
}

/// Typed view projected from or encoded into [`HashingSliceRangeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingSliceRangeView {
    /// Zero-based starting byte offset within the committed object.
    pub slice_start: u64,
    /// Requested slice byte length (`<= form.max_slice_bytes`, `slice_start + slice_byte_length <= u64::MAX`).
    pub slice_byte_length: u32,
}

/// Constructor parameters for [`HashingSliceRangeProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingSliceRangeProductConstructorParams {
    /// Emitted closed slice-range form descriptor.
    pub form: HashingSliceRangeForm,
    /// Typed slice-range view matching `form`.
    pub view: HashingSliceRangeView,
}

/// Receipt-decoding parameters for [`HashingSliceRangeProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingSliceRangeParams {
    /// Expected closed slice-range form descriptor accepted by the consumer.
    pub accepted_form: HashingSliceRangeForm,
}

/// Success return carrying the validated [`HashingSliceRangeView`] decoded from [`HashingSliceRangeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingSliceRangeSuccessReturn {
    /// Decoded slice-range view matching `accepted_form`.
    pub view: HashingSliceRangeView,
}

/// Owned single-family boundary product wrapper for verified-streaming slice range requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingSliceRangeProduct {
    pub(super) form: HashingSliceRangeForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`HashingVerifiedBytesProduct`], making `PlaintextAbsent`, `ClaimSet` slices,
/// and non-`CtMerkle512_4kV1` `PlaintextPublic` unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingVerifiedBytesForm {
    /// Option C1 public plaintext verified slice bytes unconditionally bound to [`CommitmentSchemeId::CtMerkle512_4kV1`].
    PlaintextPublic {
        /// Static upper bound on verified slice payload bytes (`<= MAX_VERIFIED_SLICE_BYTES`).
        max_slice_bytes: u32,
    },
    /// Keyed-disclosure plaintext verified slice bytes under `scheme_id`.
    PlaintextKeyed {
        /// Active commitment scheme governing `root`.
        scheme_id: CommitmentSchemeId,
        /// Static upper bound on verified slice payload bytes (`<= MAX_VERIFIED_SLICE_BYTES`).
        max_slice_bytes: u32,
    },
    /// Ciphertext payload verified slice bytes under `scheme_id`.
    Ciphertext {
        /// Active commitment scheme governing `root`.
        scheme_id: CommitmentSchemeId,
        /// Static upper bound on verified slice payload bytes (`<= MAX_VERIFIED_SLICE_BYTES`).
        max_slice_bytes: u32,
    },
    /// Verification sidecar verified slice bytes under `scheme_id`.
    Sidecar {
        /// Active commitment scheme governing `root`.
        scheme_id: CommitmentSchemeId,
        /// Static upper bound on verified slice payload bytes (`<= MAX_VERIFIED_SLICE_BYTES`).
        max_slice_bytes: u32,
    },
}

/// Closed typed view projected from or encoded into [`HashingVerifiedBytesProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashingVerifiedBytesView {
    /// Universal `CtMerkle512_4kV1` public plaintext verified slice bytes.
    PlaintextPublic {
        /// Verified `CtMerkle512_4kV1` Merkle root commitment.
        root: MerkleRoot,
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Zero-based starting byte offset within the committed object.
        slice_start: u64,
        /// Verified payload bytes spanning `[slice_start .. slice_start + verified_bytes.len())`.
        verified_bytes: Vec<u8>,
    },
    /// Keyed-disclosure plaintext verified slice bytes under `scheme_id`.
    PlaintextKeyed {
        /// Active commitment scheme of `root`.
        scheme_id: CommitmentSchemeId,
        /// Verified Merkle root commitment.
        root: MerkleRoot,
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Zero-based starting byte offset within the committed object.
        slice_start: u64,
        /// Verified payload bytes spanning `[slice_start .. slice_start + verified_bytes.len())`.
        verified_bytes: Vec<u8>,
    },
    /// Ciphertext payload verified slice bytes under `scheme_id`.
    Ciphertext {
        /// Active commitment scheme of `root`.
        scheme_id: CommitmentSchemeId,
        /// Verified Merkle root commitment.
        root: MerkleRoot,
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Zero-based starting byte offset within the committed object.
        slice_start: u64,
        /// Verified payload bytes spanning `[slice_start .. slice_start + verified_bytes.len())`.
        verified_bytes: Vec<u8>,
    },
    /// Verification sidecar verified slice bytes under `scheme_id`.
    Sidecar {
        /// Active commitment scheme of `root`.
        scheme_id: CommitmentSchemeId,
        /// Verified Merkle root commitment.
        root: MerkleRoot,
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Zero-based starting byte offset within the committed object.
        slice_start: u64,
        /// Verified payload bytes spanning `[slice_start .. slice_start + verified_bytes.len())`.
        verified_bytes: Vec<u8>,
    },
}

/// Constructor parameters for [`HashingVerifiedBytesProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingVerifiedBytesProductConstructorParams {
    /// Emitted closed verified-bytes form descriptor.
    pub form: HashingVerifiedBytesForm,
    /// Typed verified-bytes view matching `form`.
    pub view: HashingVerifiedBytesView,
}

/// Receipt-decoding parameters for [`HashingVerifiedBytesProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingVerifiedBytesParams {
    /// Expected closed verified-bytes form descriptor accepted by the consumer.
    pub accepted_form: HashingVerifiedBytesForm,
}

/// Success return carrying the validated [`HashingVerifiedBytesView`] decoded from [`HashingVerifiedBytesProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeHashingVerifiedBytesSuccessReturn {
    /// Decoded verified-bytes view matching `accepted_form`.
    pub view: HashingVerifiedBytesView,
}

/// Owned single-family boundary product wrapper emitted by `VerifySliceProof`.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-VERIFIED-BYTES-ENCODE-SUCCESS, BRANCH-VERIFIED-BYTES-DECODE-SUCCESS
/// // Contract: HashingVerifiedBytesProduct enforces Option C1 CtMerkle512_4kV1 on PlaintextPublic and round-trips verified slice bytes.
/// // Arrange: CtMerkle512_4kV1 MerkleRoot, PlaintextPublic form (max 4096B), and a 4-byte verified slice inside an 8192-byte object.
/// // Act: construct HashingVerifiedBytesProduct via try_new and decode via decode_receipt.
/// // Assert: decoded view equals the original PlaintextPublic view.
/// use hashing_port::declaration::{
///     DecodeHashingVerifiedBytesParams, HashingDeclarationError, HashingVerifiedBytesForm,
///     HashingVerifiedBytesProduct, HashingVerifiedBytesProductConstructorParams,
///     HashingVerifiedBytesView,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x42_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(HashingDeclarationError::MerkleCommitment)?;
/// let form = HashingVerifiedBytesForm::PlaintextPublic {
///     max_slice_bytes: 4_096,
/// };
/// let view = HashingVerifiedBytesView::PlaintextPublic {
///     root,
///     total_byte_length: 8_192,
///     slice_start: 1_024,
///     verified_bytes: vec![1, 2, 3, 4],
/// };
///
/// // Act
/// let product = HashingVerifiedBytesProduct::try_new(
///     HashingVerifiedBytesProductConstructorParams {
///         form,
///         view: view.clone(),
///     },
/// )?;
/// let decoded = product.decode_receipt(DecodeHashingVerifiedBytesParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(decoded.view, view);
/// # Ok::<(), HashingDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingVerifiedBytesProduct {
    pub(super) form: HashingVerifiedBytesForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Two-arm outcome returned by [`HashingByteInputProduct::try_new`].
pub type HashingByteInputProductTryNewReturn =
    Result<HashingByteInputProduct, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingByteInputProduct::decode_receipt`].
pub type DecodeHashingByteInputReturn =
    Result<DecodeHashingByteInputSuccessReturn, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSecretInputProduct::try_new`].
pub type HashingSecretInputProductTryNewReturn =
    Result<HashingSecretInputProduct, HashingDeclarationError>;

/// Two-arm `KMAC256` digest outcome returned by `keyed_digest` across secret and single-use hashing products.
pub type HashingKeyedDigestReturn = Result<KeyedDigest, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSecretInputProduct::decode_receipt`].
pub type DecodeHashingSecretInputReturn =
    Result<DecodeHashingSecretInputSuccessReturn, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSingleUseInputProduct::try_new`].
pub type HashingSingleUseInputProductTryNewReturn =
    Result<HashingSingleUseInputProduct, HashingSingleUseEncodeError>;

/// Two-arm borrowed outcome returned by [`HashingSingleUseInputProduct::decode_receipt`].
pub type DecodeHashingSingleUseInputReturn<'a> =
    Result<DecodeHashingSingleUseInputSuccessReturn<'a>, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSliceRangeProduct::try_new`].
pub type HashingSliceRangeProductTryNewReturn =
    Result<HashingSliceRangeProduct, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSliceRangeProduct::decode_receipt`].
pub type DecodeHashingSliceRangeReturn =
    Result<DecodeHashingSliceRangeSuccessReturn, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingVerifiedBytesProduct::try_new`].
pub type HashingVerifiedBytesProductTryNewReturn =
    Result<HashingVerifiedBytesProduct, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingVerifiedBytesProduct::decode_receipt`].
pub type DecodeHashingVerifiedBytesReturn =
    Result<DecodeHashingVerifiedBytesSuccessReturn, HashingDeclarationError>;
