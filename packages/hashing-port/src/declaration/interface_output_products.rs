//! Custody-audit outcome, `bytes64` digest, public `XOF`, and secret `XOF` single-family boundary product types and
//! return aliases for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleRoot,
};

use super::interface::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingCustomizationMode, HashingDeclarationError,
    HashingSecurityTier,
};

/// Closed bounded form descriptor for [`HashingCustodyAuditOutcomeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingCustodyAuditOutcomeForm {
    /// Active commitment scheme of the audited target object.
    pub scheme_id: CommitmentSchemeId,
}

/// Typed view projected from or encoded into [`HashingCustodyAuditOutcomeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingCustodyAuditOutcomeView {
    /// Active commitment scheme matching `form.scheme_id` and `target_root.scheme_id()`.
    pub scheme_id: CommitmentSchemeId,
    /// Non-zero `32`-byte replay-prevention challenge nonce.
    pub challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    /// Audited non-zero target Merkle root commitment.
    pub target_root: MerkleRoot,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Audited zero-based leaf index (`< scheme_id.total_leaf_count(total_byte_length)`).
    pub challenged_leaf_index: u64,
    /// Verified payload byte length of `challenged_leaf_index`.
    pub verified_leaf_byte_length: u32,
}

/// Constructor parameters for [`HashingCustodyAuditOutcomeProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingCustodyAuditOutcomeProductConstructorParams {
    /// Emitted closed custody-audit outcome form descriptor.
    pub form: HashingCustodyAuditOutcomeForm,
    /// Typed custody-audit outcome view matching `form`.
    pub view: HashingCustodyAuditOutcomeView,
}

/// Receipt-decoding parameters for [`HashingCustodyAuditOutcomeProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingCustodyAuditOutcomeParams {
    /// Expected closed custody-audit outcome form descriptor accepted by the consumer.
    pub accepted_form: HashingCustodyAuditOutcomeForm,
}

/// Success return carrying the validated [`HashingCustodyAuditOutcomeView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingCustodyAuditOutcomeSuccessReturn {
    /// Decoded custody-audit outcome view matching `accepted_form`.
    pub view: HashingCustodyAuditOutcomeView,
}

/// Owned single-family boundary product wrapper emitted by `AuditCustodyResponse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingCustodyAuditOutcomeProduct {
    pub(super) form: HashingCustodyAuditOutcomeForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`HashingBytes64DigestProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingBytes64DigestForm {
    /// Required hashing security tier.
    pub security_tier: HashingSecurityTier,
    /// Domain customization mode.
    pub customization_mode: HashingCustomizationMode,
}

/// Typed view projected from or encoded into [`HashingBytes64DigestProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingBytes64DigestView {
    /// Hashing security tier matching `form.security_tier`.
    pub security_tier: HashingSecurityTier,
    /// Domain customization mode matching `form.customization_mode`.
    pub customization_mode: HashingCustomizationMode,
    /// Raw `64`-byte non-scalar digest output.
    pub digest_bytes: [u8; BYTES64_DIGEST_BYTE_LENGTH],
}

/// Constructor parameters for [`HashingBytes64DigestProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingBytes64DigestProductConstructorParams {
    /// Emitted closed `bytes64` digest form descriptor.
    pub form: HashingBytes64DigestForm,
    /// Typed `bytes64` digest view matching `form`.
    pub view: HashingBytes64DigestView,
}

/// Receipt-decoding parameters for [`HashingBytes64DigestProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingBytes64DigestParams {
    /// Expected closed `bytes64` digest form descriptor accepted by the consumer.
    pub accepted_form: HashingBytes64DigestForm,
}

/// Success return carrying the validated [`HashingBytes64DigestView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingBytes64DigestSuccessReturn {
    /// Decoded `bytes64` digest view matching `accepted_form`.
    pub view: HashingBytes64DigestView,
}

/// Owned single-family boundary product wrapper for public `64`-byte non-scalar digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingBytes64DigestProduct {
    pub(super) form: HashingBytes64DigestForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`HashingXofOutputProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingXofOutputForm {
    /// Required hashing security tier.
    pub security_tier: HashingSecurityTier,
    /// Domain customization mode.
    pub customization_mode: HashingCustomizationMode,
    /// Exact output stream byte length (`1..=MAX_HASHING_XOF_OUTPUT_BYTES`).
    pub output_byte_length: u32,
}

/// Typed view projected from or encoded into [`HashingXofOutputProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingXofOutputView {
    /// Hashing security tier matching `form.security_tier`.
    pub security_tier: HashingSecurityTier,
    /// Domain customization mode matching `form.customization_mode`.
    pub customization_mode: HashingCustomizationMode,
    /// Public extendable-output bytes of exact length `form.output_byte_length`.
    pub output_bytes: Vec<u8>,
}

/// Constructor parameters for [`HashingXofOutputProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingXofOutputProductConstructorParams {
    /// Emitted closed public XOF output form descriptor.
    pub form: HashingXofOutputForm,
    /// Typed public XOF output view matching `form`.
    pub view: HashingXofOutputView,
}

/// Receipt-decoding parameters for [`HashingXofOutputProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingXofOutputParams {
    /// Expected closed public XOF output form descriptor accepted by the consumer.
    pub accepted_form: HashingXofOutputForm,
}

/// Success return carrying the validated [`HashingXofOutputView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeHashingXofOutputSuccessReturn {
    /// Decoded public XOF output view matching `accepted_form`.
    pub view: HashingXofOutputView,
}

/// Owned single-family boundary product wrapper for public extendable-output byte streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingXofOutputProduct {
    pub(super) form: HashingXofOutputForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`HashingSecretXofOutputProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingSecretXofOutputForm {
    /// Required hashing security tier.
    pub security_tier: HashingSecurityTier,
    /// Domain customization mode.
    pub customization_mode: HashingCustomizationMode,
    /// Closed secret output form descriptor (`declared_byte_length` in `1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`).
    pub output_secret_form: SecretFormDescriptor,
}

/// Typed view holding a [`SecretWrapper`] for [`HashingSecretXofOutputProduct`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingSecretXofOutputView {
    /// Hashing security tier matching `form.security_tier`.
    pub security_tier: HashingSecurityTier,
    /// Domain customization mode matching `form.customization_mode`.
    pub customization_mode: HashingCustomizationMode,
    /// Secret-wrapped extendable-output material matching `form.output_secret_form`.
    pub output_secret: SecretWrapper,
}

/// Constructor parameters for [`HashingSecretXofOutputProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingSecretXofOutputProductConstructorParams {
    /// Emitted closed secret XOF output form descriptor.
    pub form: HashingSecretXofOutputForm,
    /// Typed secret-wrapped XOF output view matching `form`.
    pub view: HashingSecretXofOutputView,
}

/// Receipt-decoding parameters for [`HashingSecretXofOutputProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHashingSecretXofOutputParams {
    /// Expected closed secret XOF output form descriptor accepted by the consumer.
    pub accepted_form: HashingSecretXofOutputForm,
}

/// Success return carrying the validated [`HashingSecretXofOutputView`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeHashingSecretXofOutputSuccessReturn {
    /// Decoded secret-wrapped XOF output view matching `accepted_form`.
    pub view: HashingSecretXofOutputView,
}

/// Owned single-family boundary product wrapper storing its `V1` canonical secret XOF frame inside a private
/// [`SecretWrapper`].
#[derive(Clone)]
pub struct HashingSecretXofOutputProduct {
    pub(super) form: HashingSecretXofOutputForm,
    pub(super) encoded_secret: SecretWrapper,
}

/// Two-arm outcome returned by [`HashingCustodyAuditOutcomeProduct::try_new`].
pub type HashingCustodyAuditOutcomeProductTryNewReturn =
    Result<HashingCustodyAuditOutcomeProduct, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingCustodyAuditOutcomeProduct::decode_receipt`].
pub type DecodeHashingCustodyAuditOutcomeReturn =
    Result<DecodeHashingCustodyAuditOutcomeSuccessReturn, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingBytes64DigestProduct::try_new`].
pub type HashingBytes64DigestProductTryNewReturn =
    Result<HashingBytes64DigestProduct, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingBytes64DigestProduct::decode_receipt`].
pub type DecodeHashingBytes64DigestReturn =
    Result<DecodeHashingBytes64DigestSuccessReturn, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingXofOutputProduct::try_new`].
pub type HashingXofOutputProductTryNewReturn =
    Result<HashingXofOutputProduct, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingXofOutputProduct::decode_receipt`].
pub type DecodeHashingXofOutputReturn =
    Result<DecodeHashingXofOutputSuccessReturn, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSecretXofOutputProduct::try_new`].
pub type HashingSecretXofOutputProductTryNewReturn =
    Result<HashingSecretXofOutputProduct, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSecretXofOutputProduct::decode_receipt`].
pub type DecodeHashingSecretXofOutputReturn =
    Result<DecodeHashingSecretXofOutputSuccessReturn, HashingDeclarationError>;
