//! Closed-set spellings, `Display` implementations, kind projection, and upstream `source()`
//! delegation for [`Aes256CtrErrorKind`] and [`Aes256CtrErrorReason`] in [`super`] (`CR-01`,
//! `CR-07`).

use std::fmt::{Display, Formatter};

use cipher_port::error::CipherStdErrorSourceRef;

use super::interface::{Aes256CtrErrorKind, Aes256CtrErrorReason};

impl Aes256CtrErrorKind {
    /// Complete ordered array of all nine closed [`Aes256CtrErrorKind`] variants in strictly
    /// ascending derived `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::CounterOverflow,
        Self::AlignmentRefusal,
        Self::ReceiptRefusal,
        Self::CipherDeclaration,
        Self::SecretWrapper,
        Self::SingleUseWrapper,
        Self::KeyLengthMismatch,
        Self::IvLengthMismatch,
        Self::KeystreamExhausted,
    ];

    /// Total canonical lowercase snake-case spelling for this member error kind, declaring zero
    /// numeric error codes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CounterOverflow => "counter_overflow",
            Self::AlignmentRefusal => "alignment_refusal",
            Self::ReceiptRefusal => "receipt_refusal",
            Self::CipherDeclaration => "cipher_declaration",
            Self::SecretWrapper => "secret_wrapper",
            Self::SingleUseWrapper => "single_use_wrapper",
            Self::KeyLengthMismatch => "key_length_mismatch",
            Self::IvLengthMismatch => "iv_length_mismatch",
            Self::KeystreamExhausted => "keystream_exhausted",
        }
    }
}

impl Display for Aes256CtrErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Aes256CtrErrorReason {
    /// Projects this refusal reason 1:1 onto its closed [`Aes256CtrErrorKind`].
    #[must_use]
    pub const fn kind(&self) -> Aes256CtrErrorKind {
        match self {
            Self::CounterOverflow(_) => Aes256CtrErrorKind::CounterOverflow,
            Self::AlignmentRefusal(_) => Aes256CtrErrorKind::AlignmentRefusal,
            Self::ReceiptRefusal { .. } => Aes256CtrErrorKind::ReceiptRefusal,
            Self::CipherDeclaration(_) => Aes256CtrErrorKind::CipherDeclaration,
            Self::SecretWrapper(_) => Aes256CtrErrorKind::SecretWrapper,
            Self::SingleUseWrapper(_) => Aes256CtrErrorKind::SingleUseWrapper,
            Self::KeyLengthMismatch { .. } => Aes256CtrErrorKind::KeyLengthMismatch,
            Self::IvLengthMismatch { .. } => Aes256CtrErrorKind::IvLengthMismatch,
            Self::KeystreamExhausted { .. } => Aes256CtrErrorKind::KeystreamExhausted,
        }
    }

    /// Borrows the intact upstream `std::error::Error` source on upstream-carrying variants and
    /// returns `None` on direct value refusals.
    #[must_use]
    pub fn source(&self) -> Option<CipherStdErrorSourceRef<'_>> {
        match self {
            Self::ReceiptRefusal { slot: _, reason } => reason.source(),
            Self::CipherDeclaration(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::CounterOverflow(_)
            | Self::AlignmentRefusal(_)
            | Self::KeyLengthMismatch { .. }
            | Self::IvLengthMismatch { .. }
            | Self::KeystreamExhausted { .. } => None,
        }
    }
}

impl Display for Aes256CtrErrorReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CounterOverflow(reason) => write!(f, "aes_256_ctr counter overflow: {reason}"),
            Self::AlignmentRefusal(reason) => write!(f, "aes_256_ctr alignment refusal: {reason}"),
            Self::ReceiptRefusal { slot, reason } => {
                write!(
                    f,
                    "aes_256_ctr receipt refusal on {}: {reason}",
                    slot.name()
                )
            }
            Self::CipherDeclaration(err) => {
                write!(f, "aes_256_ctr cipher declaration error: {err}")
            }
            Self::SecretWrapper(err) => write!(f, "aes_256_ctr secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => {
                write!(f, "aes_256_ctr single-use wrapper error: {err}")
            }
            Self::KeyLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "aes_256_ctr piece-group key length mismatch: expected {expected_bytes} bytes, received {actual_bytes} bytes"
            ),
            Self::IvLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "aes_256_ctr initialization-vector length mismatch: expected {expected_bytes} bytes, received {actual_bytes} bytes"
            ),
            Self::KeystreamExhausted {
                operation,
                starting_block_index,
                slice_byte_length,
            } => write!(
                f,
                "aes_256_ctr keystream exhausted during {} (starting_block_index={starting_block_index}, slice_byte_length={slice_byte_length})",
                operation.name()
            ),
        }
    }
}
