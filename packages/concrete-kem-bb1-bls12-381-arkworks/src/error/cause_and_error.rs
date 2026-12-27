//! Implementations for [`Bb1Bls12_381ArkworksErrorCause`] and [`Bb1Bls12_381ArkworksError`] over [`super::interface`].

use entropy_port::error::{EntropyDisposition, EntropyError};
use hashing_port::error::{HashingDisposition, HashingError};
use kdf_port::error::{KdfDisposition, KdfError};
use kem_port::declaration::{KemDeclarationError, KemIdentifier, KemOperation};
use kem_port::error::{KemDisposition, KemError, KemStdErrorSource};

use crate::declaration::Bb1Bls12_381ArkworksDeclarationError;

use super::interface::{
    Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorKind,
    Bb1Bls12_381ArkworksErrorParams, Bb1Bls12_381ArkworksErrorParts,
    Bb1Bls12_381ArkworksPreEffectDisposition, Bb1Bls12_381ArkworksRecoveryParams,
};

impl Bb1Bls12_381ArkworksErrorCause {
    /// Projects the closed [`Bb1Bls12_381ArkworksErrorKind`] classifier for this cause arm without inspecting text.
    #[must_use]
    pub const fn kind(&self) -> Bb1Bls12_381ArkworksErrorKind {
        match self {
            Self::Entropy { .. } => Bb1Bls12_381ArkworksErrorKind::Entropy,
            Self::Hashing { .. } => Bb1Bls12_381ArkworksErrorKind::Hashing,
            Self::Kdf { .. } => Bb1Bls12_381ArkworksErrorKind::Kdf,
            Self::Declaration(_) => Bb1Bls12_381ArkworksErrorKind::Declaration,
            Self::KemDeclaration(_) => Bb1Bls12_381ArkworksErrorKind::KemDeclaration,
            Self::HolderGrantForbidden => Bb1Bls12_381ArkworksErrorKind::HolderGrantForbidden,
            Self::InputEncoding { .. } => Bb1Bls12_381ArkworksErrorKind::InputEncoding,
            Self::PairingVerification { .. } => Bb1Bls12_381ArkworksErrorKind::PairingVerification,
            Self::ScalarArithmetic { .. } => Bb1Bls12_381ArkworksErrorKind::ScalarArithmetic,
            Self::CrossSlotBinding { .. } => Bb1Bls12_381ArkworksErrorKind::CrossSlotBinding,
            Self::OutputEncoding { .. } => Bb1Bls12_381ArkworksErrorKind::OutputEncoding,
        }
    }

    /// Projects the concrete's pre-effect failure disposition while preserving inner family errors unchanged.
    #[must_use]
    pub fn pre_effect_disposition(&self) -> Bb1Bls12_381ArkworksPreEffectDisposition {
        match self {
            Self::Entropy { source, .. } => match source.disposition() {
                EntropyDisposition::ValueRefusal => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
                }
                EntropyDisposition::PreEffectFailure
                | EntropyDisposition::SettledPostEffectFailure
                | EntropyDisposition::AmbiguousInFlightFailure => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure
                }
            },
            Self::Hashing { source, .. } => match source.disposition() {
                HashingDisposition::ValueRefusal => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
                }
                HashingDisposition::PreEffectFailure
                | HashingDisposition::SettledPostEffectFailure
                | HashingDisposition::AmbiguousInFlightFailure => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure
                }
            },
            Self::Kdf { source, .. } => match source.disposition() {
                KdfDisposition::ValueRefusal => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
                }
                KdfDisposition::PreEffectFailure
                | KdfDisposition::SettledPostEffectFailure
                | KdfDisposition::AmbiguousInFlightFailure => {
                    Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure
                }
            },
            Self::Declaration(_)
            | Self::KemDeclaration(_)
            | Self::HolderGrantForbidden
            | Self::InputEncoding { .. }
            | Self::PairingVerification { .. }
            | Self::ScalarArithmetic { .. }
            | Self::CrossSlotBinding { .. }
            | Self::OutputEncoding { .. } => Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal,
        }
    }

    /// Borrows the preserved inner [`EntropyError`] when this cause is [`Self::Entropy`].
    #[must_use]
    pub const fn entropy_error(&self) -> Option<&EntropyError> {
        match self {
            Self::Entropy { source, .. } => Some(source),
            Self::Hashing { .. }
            | Self::Kdf { .. }
            | Self::Declaration(_)
            | Self::KemDeclaration(_)
            | Self::HolderGrantForbidden
            | Self::InputEncoding { .. }
            | Self::PairingVerification { .. }
            | Self::ScalarArithmetic { .. }
            | Self::CrossSlotBinding { .. }
            | Self::OutputEncoding { .. } => None,
        }
    }

    /// Borrows the preserved inner [`HashingError`] when this cause is [`Self::Hashing`].
    #[must_use]
    pub const fn hashing_error(&self) -> Option<&HashingError> {
        match self {
            Self::Hashing { source, .. } => Some(source),
            Self::Entropy { .. }
            | Self::Kdf { .. }
            | Self::Declaration(_)
            | Self::KemDeclaration(_)
            | Self::HolderGrantForbidden
            | Self::InputEncoding { .. }
            | Self::PairingVerification { .. }
            | Self::ScalarArithmetic { .. }
            | Self::CrossSlotBinding { .. }
            | Self::OutputEncoding { .. } => None,
        }
    }

    /// Borrows the preserved inner [`KdfError`] when this cause is [`Self::Kdf`].
    #[must_use]
    pub const fn kdf_error(&self) -> Option<&KdfError> {
        match self {
            Self::Kdf { source, .. } => Some(source),
            Self::Entropy { .. }
            | Self::Hashing { .. }
            | Self::Declaration(_)
            | Self::KemDeclaration(_)
            | Self::HolderGrantForbidden
            | Self::InputEncoding { .. }
            | Self::PairingVerification { .. }
            | Self::ScalarArithmetic { .. }
            | Self::CrossSlotBinding { .. }
            | Self::OutputEncoding { .. } => None,
        }
    }

    /// Borrows the preserved [`Bb1Bls12_381ArkworksDeclarationError`] when this cause is [`Self::Declaration`].
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&Bb1Bls12_381ArkworksDeclarationError> {
        match self {
            Self::Declaration(source) => Some(source),
            Self::Entropy { .. }
            | Self::Hashing { .. }
            | Self::Kdf { .. }
            | Self::KemDeclaration(_)
            | Self::HolderGrantForbidden
            | Self::InputEncoding { .. }
            | Self::PairingVerification { .. }
            | Self::ScalarArithmetic { .. }
            | Self::CrossSlotBinding { .. }
            | Self::OutputEncoding { .. } => None,
        }
    }

    /// Borrows the preserved [`KemDeclarationError`] when this cause is [`Self::KemDeclaration`].
    #[must_use]
    pub const fn kem_declaration_error(&self) -> Option<&KemDeclarationError> {
        match self {
            Self::KemDeclaration(source) => Some(source),
            Self::Entropy { .. }
            | Self::Hashing { .. }
            | Self::Kdf { .. }
            | Self::Declaration(_)
            | Self::HolderGrantForbidden
            | Self::InputEncoding { .. }
            | Self::PairingVerification { .. }
            | Self::ScalarArithmetic { .. }
            | Self::CrossSlotBinding { .. }
            | Self::OutputEncoding { .. } => None,
        }
    }

    /// Exposes the preserved inner error as [`KemStdErrorSource`] for `std::error::Error::source` traversal.
    #[must_use]
    pub fn std_error_source(&self) -> Option<KemStdErrorSource<'_>> {
        match self {
            Self::Entropy { source, .. } => Some(source),
            Self::Hashing { source, .. } => Some(source),
            Self::Kdf { source, .. } => Some(source),
            Self::Declaration(source) => Some(source),
            Self::KemDeclaration(source) => Some(source),
            Self::HolderGrantForbidden
            | Self::InputEncoding { .. }
            | Self::PairingVerification { .. }
            | Self::ScalarArithmetic { .. }
            | Self::CrossSlotBinding { .. }
            | Self::OutputEncoding { .. } => None,
        }
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksErrorCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entropy {
                member,
                requested_bytes,
                source,
            } => write!(
                f,
                "entropy(member={}, requested_bytes={requested_bytes}): {source}",
                member.name()
            ),
            Self::Hashing {
                member,
                hashing_operation,
                source,
            } => write!(
                f,
                "hashing(member={}, operation={}): {source}",
                member.name(),
                hashing_operation.name()
            ),
            Self::Kdf {
                member,
                operation_mode,
                domain_profile,
                source,
            } => write!(
                f,
                "kdf(member={}, mode={}, profile={}): {source}",
                member.name(),
                operation_mode.name(),
                domain_profile.name()
            ),
            Self::Declaration(source) => write!(f, "declaration: {source}"),
            Self::KemDeclaration(source) => write!(f, "kem_declaration: {source}"),
            Self::HolderGrantForbidden => {
                f.write_str("holder_grant_forbidden under entitlement scope")
            }
            Self::InputEncoding { slot, reason } => write!(
                f,
                "input_encoding(slot={}, reason={})",
                slot.name(),
                reason.name()
            ),
            Self::PairingVerification { posture, reason } => write!(
                f,
                "pairing_verification(posture={}, reason={})",
                posture.name(),
                reason.name()
            ),
            Self::ScalarArithmetic { reason } => {
                write!(f, "scalar_arithmetic(reason={})", reason.name())
            }
            Self::CrossSlotBinding {
                input_slot,
                mismatch,
            } => write!(
                f,
                "cross_slot_binding(input_slot={}, mismatch={})",
                input_slot.name(),
                mismatch.name()
            ),
            Self::OutputEncoding { slot, reason } => write!(
                f,
                "output_encoding(slot={}, reason={})",
                slot.name(),
                reason.name()
            ),
        }
    }
}

impl Bb1Bls12_381ArkworksError {
    /// Total constructor binding `member` unconditionally to [`KemIdentifier::Bb1Bls12_381Arkworks`] and moving `params.operation` and `params.cause` intact into private custody.
    #[must_use]
    pub fn new(params: Bb1Bls12_381ArkworksErrorParams) -> Self {
        Self {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            operation: params.operation,
            cause: Box::new(params.cause),
        }
    }

    /// Returns the fixed concrete member identifier ([`KemIdentifier::Bb1Bls12_381Arkworks`]).
    #[must_use]
    pub const fn member(&self) -> KemIdentifier {
        self.member
    }

    /// Returns the cohesive `kem-port` operation during which this failure occurred.
    #[must_use]
    pub const fn operation(&self) -> KemOperation {
        self.operation
    }

    /// Returns the closed [`Bb1Bls12_381ArkworksErrorKind`] classifier for this failure's cause.
    #[must_use]
    pub const fn kind(&self) -> Bb1Bls12_381ArkworksErrorKind {
        self.cause().kind()
    }

    /// Borrows the uniquely owned [`Bb1Bls12_381ArkworksErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &Bb1Bls12_381ArkworksErrorCause {
        &self.cause
    }

    /// Returns this failure's closed [`Bb1Bls12_381ArkworksPreEffectDisposition`].
    #[must_use]
    pub fn pre_effect_disposition(&self) -> Bb1Bls12_381ArkworksPreEffectDisposition {
        self.cause.pre_effect_disposition()
    }

    /// Projects this failure's pre-effect disposition onto [`KemDisposition`].
    #[must_use]
    pub fn kem_disposition(&self) -> KemDisposition {
        self.pre_effect_disposition().to_kem_disposition()
    }

    /// Borrows the preserved inner [`EntropyError`] when present.
    #[must_use]
    pub const fn entropy_error(&self) -> Option<&EntropyError> {
        self.cause().entropy_error()
    }

    /// Borrows the preserved inner [`HashingError`] when present.
    #[must_use]
    pub const fn hashing_error(&self) -> Option<&HashingError> {
        self.cause().hashing_error()
    }

    /// Borrows the preserved inner [`KdfError`] when present.
    #[must_use]
    pub const fn kdf_error(&self) -> Option<&KdfError> {
        self.cause().kdf_error()
    }

    /// Borrows the preserved [`Bb1Bls12_381ArkworksDeclarationError`] when present.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&Bb1Bls12_381ArkworksDeclarationError> {
        self.cause().declaration_error()
    }

    /// Borrows the preserved [`KemDeclarationError`] when present.
    #[must_use]
    pub const fn kem_declaration_error(&self) -> Option<&KemDeclarationError> {
        self.cause().kem_declaration_error()
    }

    /// Dismantles `self` by move into [`Bb1Bls12_381ArkworksErrorParts`] so callers can recover owned inner errors and any nested single-use wrappers without dropping them.
    #[must_use]
    pub fn into_parts(self) -> Bb1Bls12_381ArkworksErrorParts {
        Bb1Bls12_381ArkworksErrorParts {
            member: self.member,
            operation: self.operation,
            cause: *self.cause,
        }
    }

    /// Lifts `self` intact as an opaque member source on [`KemError`] alongside `params.unconsumed_single_use`.
    #[must_use]
    pub fn into_kem_error(self, params: Bb1Bls12_381ArkworksRecoveryParams) -> KemError {
        match self.pre_effect_disposition() {
            Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal => {
                KemError::from_value_refusal_member(self, params.unconsumed_single_use)
            }
            Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure => {
                KemError::from_pre_effect_member(self, params.unconsumed_single_use)
            }
        }
    }
}

impl From<Bb1Bls12_381ArkworksErrorParams> for Bb1Bls12_381ArkworksError {
    fn from(params: Bb1Bls12_381ArkworksErrorParams) -> Self {
        Self::new(params)
    }
}

impl std::fmt::Display for Bb1Bls12_381ArkworksError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} error ({}): {}",
            self.member.name(),
            self.operation.name(),
            self.kind().name(),
            self.cause
        )
    }
}

impl std::error::Error for Bb1Bls12_381ArkworksError {
    fn source(&self) -> Option<KemStdErrorSource<'_>> {
        self.cause.std_error_source()
    }
}
