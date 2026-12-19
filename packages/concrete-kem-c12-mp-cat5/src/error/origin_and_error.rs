//! Implementations of [`C12MpCat5ErrorOrigin`] and [`C12MpCat5Error`] for [`super`].

use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{EntropyDisposition, EntropyError};
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::{HashingDisposition, HashingError};
use kdf_port::declaration::KdfDeclarationError;
use kdf_port::error::{KdfDisposition, KdfError};
use kem_port::declaration::{KemDeclarationError, KemIdentifier};
use kem_port::error::{KemDisposition, KemError, KemUnconsumedInput};

use crate::declaration::{
    C12_MP_CAT5_DECLARATION_MEMBER, C12MpCat5DeclarationError, C12MpCat5InnerFamily,
};

use super::interface::{
    C12MpCat5Error, C12MpCat5ErrorConstructorParams, C12MpCat5ErrorKind, C12MpCat5ErrorOrigin,
    C12MpCat5ExtractEntropyErrorReturn, C12MpCat5ExtractHashingErrorReturn,
    C12MpCat5ExtractKdfErrorReturn, C12MpCat5RefusalDetail, C12MpCat5StdErrorSource,
};

impl C12MpCat5ErrorOrigin {
    /// Projects the closed [`C12MpCat5ErrorKind`] classifier for this failure origin.
    #[must_use]
    pub const fn kind(&self) -> C12MpCat5ErrorKind {
        match self {
            Self::Entropy(_) => C12MpCat5ErrorKind::Entropy,
            Self::Hashing(_) => C12MpCat5ErrorKind::Hashing,
            Self::Kdf(_) => C12MpCat5ErrorKind::Kdf,
            Self::Declaration(_) => C12MpCat5ErrorKind::Declaration,
            Self::KemDeclaration(_) => C12MpCat5ErrorKind::KemDeclaration,
            Self::EntropyDeclaration(_) => C12MpCat5ErrorKind::EntropyDeclaration,
            Self::HashingDeclaration(_) => C12MpCat5ErrorKind::HashingDeclaration,
            Self::KdfDeclaration(_) => C12MpCat5ErrorKind::KdfDeclaration,
            Self::Refusal(_) => C12MpCat5ErrorKind::Refusal,
        }
    }

    /// Projects the originating inner collaborator family (`Entropy`, `Hashing`, or `Kdf`), delegating [`Self::Refusal`] to [`C12MpCat5RefusalDetail::inner_family`].
    #[must_use]
    pub const fn inner_family(&self) -> Option<C12MpCat5InnerFamily> {
        match self {
            Self::Refusal(detail) => detail.inner_family(),
            Self::Entropy(_)
            | Self::Hashing(_)
            | Self::Kdf(_)
            | Self::Declaration(_)
            | Self::KemDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::KdfDeclaration(_) => self.kind().inner_family(),
        }
    }

    /// Maps this failure origin deterministically onto its concrete-independent [`KemDisposition`].
    #[must_use]
    pub fn kem_disposition(&self) -> KemDisposition {
        match self {
            Self::Entropy(inner) => match inner.disposition() {
                EntropyDisposition::ValueRefusal => KemDisposition::ValueRefusal,
                EntropyDisposition::PreEffectFailure => KemDisposition::PreEffectFailure,
                EntropyDisposition::SettledPostEffectFailure => {
                    KemDisposition::SettledPostEffectFailure
                }
                EntropyDisposition::AmbiguousInFlightFailure => {
                    KemDisposition::AmbiguousInFlightFailure
                }
            },
            Self::Hashing(inner) => match inner.disposition() {
                HashingDisposition::ValueRefusal => KemDisposition::ValueRefusal,
                HashingDisposition::PreEffectFailure => KemDisposition::PreEffectFailure,
                HashingDisposition::SettledPostEffectFailure => {
                    KemDisposition::SettledPostEffectFailure
                }
                HashingDisposition::AmbiguousInFlightFailure => {
                    KemDisposition::AmbiguousInFlightFailure
                }
            },
            Self::Kdf(inner) => match inner.disposition() {
                KdfDisposition::ValueRefusal => KemDisposition::ValueRefusal,
                KdfDisposition::PreEffectFailure => KemDisposition::PreEffectFailure,
                KdfDisposition::SettledPostEffectFailure => {
                    KemDisposition::SettledPostEffectFailure
                }
                KdfDisposition::AmbiguousInFlightFailure => {
                    KemDisposition::AmbiguousInFlightFailure
                }
            },
            Self::Declaration(_)
            | Self::KemDeclaration(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::KdfDeclaration(_) => KemDisposition::PreEffectFailure,
            Self::Refusal(detail) => detail.kem_disposition(),
        }
    }
}

impl std::fmt::Display for C12MpCat5ErrorOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entropy(inner) => std::fmt::Display::fmt(inner, f),
            Self::Hashing(inner) => std::fmt::Display::fmt(inner, f),
            Self::Kdf(inner) => std::fmt::Display::fmt(inner, f),
            Self::Declaration(inner) => std::fmt::Display::fmt(inner, f),
            Self::KemDeclaration(inner) => std::fmt::Display::fmt(inner, f),
            Self::EntropyDeclaration(inner) => std::fmt::Display::fmt(inner, f),
            Self::HashingDeclaration(inner) => std::fmt::Display::fmt(inner, f),
            Self::KdfDeclaration(inner) => std::fmt::Display::fmt(inner, f),
            Self::Refusal(detail) => std::fmt::Display::fmt(detail, f),
        }
    }
}

impl From<EntropyError> for C12MpCat5ErrorOrigin {
    fn from(value: EntropyError) -> Self {
        Self::Entropy(value)
    }
}

impl From<HashingError> for C12MpCat5ErrorOrigin {
    fn from(value: HashingError) -> Self {
        Self::Hashing(value)
    }
}

impl From<KdfError> for C12MpCat5ErrorOrigin {
    fn from(value: KdfError) -> Self {
        Self::Kdf(value)
    }
}

impl From<C12MpCat5DeclarationError> for C12MpCat5ErrorOrigin {
    fn from(value: C12MpCat5DeclarationError) -> Self {
        Self::Declaration(value)
    }
}

impl From<KemDeclarationError> for C12MpCat5ErrorOrigin {
    fn from(value: KemDeclarationError) -> Self {
        Self::KemDeclaration(value)
    }
}

impl From<EntropyDeclarationError> for C12MpCat5ErrorOrigin {
    fn from(value: EntropyDeclarationError) -> Self {
        Self::EntropyDeclaration(value)
    }
}

impl From<HashingDeclarationError> for C12MpCat5ErrorOrigin {
    fn from(value: HashingDeclarationError) -> Self {
        Self::HashingDeclaration(value)
    }
}

impl From<KdfDeclarationError> for C12MpCat5ErrorOrigin {
    fn from(value: KdfDeclarationError) -> Self {
        Self::KdfDeclaration(value)
    }
}

impl From<C12MpCat5RefusalDetail> for C12MpCat5ErrorOrigin {
    fn from(value: C12MpCat5RefusalDetail) -> Self {
        Self::Refusal(value)
    }
}

impl C12MpCat5Error {
    /// Constructs a uniquely owned [`C12MpCat5Error`] from move-only [`C12MpCat5ErrorConstructorParams`] (`CR-08`).
    #[must_use]
    pub fn new(params: C12MpCat5ErrorConstructorParams) -> Self {
        Self {
            origin: params.origin,
        }
    }

    /// Returns the fixed `kem-port` member identifier bound to this error (`KemIdentifier::C12MpCat5`).
    #[must_use]
    pub const fn member_identifier(&self) -> KemIdentifier {
        C12_MP_CAT5_DECLARATION_MEMBER
    }

    /// Borrows this error's closed [`C12MpCat5ErrorOrigin`] in place.
    #[must_use]
    pub const fn origin(&self) -> &C12MpCat5ErrorOrigin {
        &self.origin
    }

    /// Projects this error's closed [`C12MpCat5ErrorKind`] classifier.
    #[must_use]
    pub const fn kind(&self) -> C12MpCat5ErrorKind {
        self.origin.kind()
    }

    /// Projects the originating inner collaborator family (`Entropy`, `Hashing`, or `Kdf`), or `None` for local and KEM-declaration failures.
    #[must_use]
    pub const fn inner_family(&self) -> Option<C12MpCat5InnerFamily> {
        self.origin.inner_family()
    }

    /// Maps this error deterministically onto its concrete-independent [`KemDisposition`].
    #[must_use]
    pub fn kem_disposition(&self) -> KemDisposition {
        self.origin.kem_disposition()
    }

    /// Borrows the preserved inner [`EntropyError`] when `self.origin` is [`C12MpCat5ErrorOrigin::Entropy`] (`CR-08`).
    #[must_use]
    pub const fn entropy_error(&self) -> Option<&EntropyError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::Entropy(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Borrows the preserved inner [`HashingError`] when `self.origin` is [`C12MpCat5ErrorOrigin::Hashing`] (`CR-08`).
    #[must_use]
    pub const fn hashing_error(&self) -> Option<&HashingError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::Hashing(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Borrows the preserved inner [`KdfError`] when `self.origin` is [`C12MpCat5ErrorOrigin::Kdf`] (`CR-08`).
    #[must_use]
    pub const fn kdf_error(&self) -> Option<&KdfError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::Kdf(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Borrows the preserved [`C12MpCat5DeclarationError`] when `self.origin` is [`C12MpCat5ErrorOrigin::Declaration`].
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&C12MpCat5DeclarationError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::Declaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Borrows the preserved [`KemDeclarationError`] when `self.origin` is [`C12MpCat5ErrorOrigin::KemDeclaration`].
    #[must_use]
    pub const fn kem_declaration_error(&self) -> Option<&KemDeclarationError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::KemDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Borrows the preserved [`EntropyDeclarationError`] when `self.origin` is [`C12MpCat5ErrorOrigin::EntropyDeclaration`].
    #[must_use]
    pub const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::EntropyDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Borrows the preserved [`HashingDeclarationError`] when `self.origin` is [`C12MpCat5ErrorOrigin::HashingDeclaration`].
    #[must_use]
    pub const fn hashing_declaration_error(&self) -> Option<&HashingDeclarationError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::HashingDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Borrows the preserved [`KdfDeclarationError`] when `self.origin` is [`C12MpCat5ErrorOrigin::KdfDeclaration`].
    #[must_use]
    pub const fn kdf_declaration_error(&self) -> Option<&KdfDeclarationError> {
        match &self.origin {
            C12MpCat5ErrorOrigin::KdfDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }

    /// Copies the confined [`C12MpCat5RefusalDetail`] when `self.origin` is [`C12MpCat5ErrorOrigin::Refusal`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<C12MpCat5RefusalDetail> {
        match &self.origin {
            C12MpCat5ErrorOrigin::Refusal(detail) => Some(*detail),
            C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_) => None,
        }
    }

    /// Consumes this error by value and returns its inner [`C12MpCat5ErrorOrigin`].
    #[must_use]
    pub fn into_origin(self) -> C12MpCat5ErrorOrigin {
        self.origin
    }

    /// Extracts the preserved inner [`EntropyError`] by move, returning `Err(self)` unconsumed on variant mismatch (`CR-08`).
    ///
    /// # Errors
    ///
    /// Returns `Err(self)` unchanged when `self.origin` is not [`C12MpCat5ErrorOrigin::Entropy`].
    pub fn try_into_entropy_error(self) -> C12MpCat5ExtractEntropyErrorReturn {
        match self.origin {
            C12MpCat5ErrorOrigin::Entropy(inner) => Ok(inner),
            origin @ (C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_)) => Err(Self { origin }),
        }
    }

    /// Extracts the preserved inner [`HashingError`] by move, returning `Err(self)` unconsumed on variant mismatch (`CR-08`).
    ///
    /// # Errors
    ///
    /// Returns `Err(self)` unchanged when `self.origin` is not [`C12MpCat5ErrorOrigin::Hashing`].
    pub fn try_into_hashing_error(self) -> C12MpCat5ExtractHashingErrorReturn {
        match self.origin {
            C12MpCat5ErrorOrigin::Hashing(inner) => Ok(inner),
            origin @ (C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Kdf(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_)) => Err(Self { origin }),
        }
    }

    /// Extracts the preserved inner [`KdfError`] by move, returning `Err(self)` unconsumed on variant mismatch (`CR-08`).
    ///
    /// # Errors
    ///
    /// Returns `Err(self)` unchanged when `self.origin` is not [`C12MpCat5ErrorOrigin::Kdf`].
    pub fn try_into_kdf_error(self) -> C12MpCat5ExtractKdfErrorReturn {
        match self.origin {
            C12MpCat5ErrorOrigin::Kdf(inner) => Ok(inner),
            origin @ (C12MpCat5ErrorOrigin::Entropy(_)
            | C12MpCat5ErrorOrigin::Hashing(_)
            | C12MpCat5ErrorOrigin::Declaration(_)
            | C12MpCat5ErrorOrigin::KemDeclaration(_)
            | C12MpCat5ErrorOrigin::EntropyDeclaration(_)
            | C12MpCat5ErrorOrigin::HashingDeclaration(_)
            | C12MpCat5ErrorOrigin::KdfDeclaration(_)
            | C12MpCat5ErrorOrigin::Refusal(_)) => Err(Self { origin }),
        }
    }

    /// Lifts this uniquely owned error into [`KemError`] preserving any unconsumed [`KemUnconsumedInput`] by move (`CR-08`).
    #[must_use]
    pub fn into_kem_error(self, unconsumed_single_use: Option<KemUnconsumedInput>) -> KemError {
        match (self.kem_disposition(), unconsumed_single_use) {
            (KemDisposition::ValueRefusal, unconsumed) => {
                KemError::from_value_refusal_member(self, unconsumed)
            }
            (KemDisposition::PreEffectFailure, unconsumed) => {
                KemError::from_pre_effect_member(self, unconsumed)
            }
            (KemDisposition::SettledPostEffectFailure, None) => {
                KemError::from_settled_post_effect_member(self)
            }
            (KemDisposition::AmbiguousInFlightFailure, None) => {
                KemError::from_ambiguous_in_flight_member(self)
            }
            (
                KemDisposition::SettledPostEffectFailure | KemDisposition::AmbiguousInFlightFailure,
                Some(unconsumed),
            ) => KemError::from_pre_effect_member(self, Some(unconsumed)),
        }
    }

    /// Recovers `&Self` by reference from an opaque [`KemError`] when it wraps a [`C12MpCat5Error`] (`CR-08`).
    #[must_use]
    pub fn recover_from_kem_error(kem_error: &KemError) -> Option<&Self> {
        kem_error.downcast_member_source_ref::<Self>()
    }
}

impl From<C12MpCat5ErrorConstructorParams> for C12MpCat5Error {
    fn from(value: C12MpCat5ErrorConstructorParams) -> Self {
        Self::new(value)
    }
}

impl From<C12MpCat5ErrorOrigin> for C12MpCat5Error {
    fn from(origin: C12MpCat5ErrorOrigin) -> Self {
        Self::new(C12MpCat5ErrorConstructorParams { origin })
    }
}

impl From<EntropyError> for C12MpCat5Error {
    fn from(value: EntropyError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<HashingError> for C12MpCat5Error {
    fn from(value: HashingError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<KdfError> for C12MpCat5Error {
    fn from(value: KdfError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<C12MpCat5DeclarationError> for C12MpCat5Error {
    fn from(value: C12MpCat5DeclarationError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<KemDeclarationError> for C12MpCat5Error {
    fn from(value: KemDeclarationError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<EntropyDeclarationError> for C12MpCat5Error {
    fn from(value: EntropyDeclarationError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<HashingDeclarationError> for C12MpCat5Error {
    fn from(value: HashingDeclarationError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<KdfDeclarationError> for C12MpCat5Error {
    fn from(value: KdfDeclarationError) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl From<C12MpCat5RefusalDetail> for C12MpCat5Error {
    fn from(value: C12MpCat5RefusalDetail) -> Self {
        Self::from(C12MpCat5ErrorOrigin::from(value))
    }
}

impl std::fmt::Display for C12MpCat5Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {}: {}",
            self.member_identifier().name(),
            self.kind().name(),
            self.origin
        )
    }
}

impl std::error::Error for C12MpCat5Error {
    fn source(&self) -> Option<C12MpCat5StdErrorSource<'_>> {
        match &self.origin {
            C12MpCat5ErrorOrigin::Entropy(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Hashing(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Kdf(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Declaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::KemDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::EntropyDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::HashingDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::KdfDeclaration(inner) => Some(inner),
            C12MpCat5ErrorOrigin::Refusal(_) => None,
        }
    }
}
