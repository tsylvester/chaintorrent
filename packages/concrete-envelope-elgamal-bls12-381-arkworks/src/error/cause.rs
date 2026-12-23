//! Implementations for [`ElgamalBls12_381ArkworksErrorCause`] projections, pre-effect disposition mapping, nested opaque-source recovery, `PartialEq`/`Eq`, and secret-free `Display`.

use std::error::Error;
use std::fmt;

use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{EntropyDisposition, EntropyError};
use envelope_port::error::EnvelopeDisposition;
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::{HashingDisposition, HashingError};

use crate::declaration::ElgamalBls12_381InnerFamily;

use super::interface::{
    ElgamalBls12_381ArkworksErrorCause, ElgamalBls12_381ErrorKind, ElgamalBls12_381RefusalDetail,
};

#[derive(Clone, Copy)]
pub(super) enum StatelessEnvelopeDisposition {
    ValueRefusal,
    PreEffectFailure,
}

impl ElgamalBls12_381ArkworksErrorCause {
    /// Projects this cause onto its closed [`ElgamalBls12_381ErrorKind`] without `Debug` formatting (`CR-04`).
    #[must_use]
    pub const fn kind(&self) -> ElgamalBls12_381ErrorKind {
        match self {
            Self::Entropy(_) => ElgamalBls12_381ErrorKind::Entropy,
            Self::EntropyDeclaration(_) => ElgamalBls12_381ErrorKind::EntropyDeclaration,
            Self::Hashing(_) => ElgamalBls12_381ErrorKind::Hashing,
            Self::HashingDeclaration(_) => ElgamalBls12_381ErrorKind::HashingDeclaration,
            Self::ConcreteRefusal(_) => ElgamalBls12_381ErrorKind::ConcreteRefusal,
        }
    }

    /// Projects the owning [`ElgamalBls12_381InnerFamily`] when this cause originated in an inner `entropy-port` or `hashing-port` call, or `None` on concrete refusals (`CR-04`).
    #[must_use]
    pub const fn inner_family(&self) -> Option<ElgamalBls12_381InnerFamily> {
        match self {
            Self::Entropy(_) | Self::EntropyDeclaration(_) => {
                Some(ElgamalBls12_381InnerFamily::Entropy)
            }
            Self::Hashing(_) | Self::HashingDeclaration(_) => {
                Some(ElgamalBls12_381InnerFamily::Hashing)
            }
            Self::ConcreteRefusal(_) => None,
        }
    }

    pub(super) fn stateless_disposition(&self) -> StatelessEnvelopeDisposition {
        match self {
            Self::Entropy(error) => match error.disposition() {
                EntropyDisposition::ValueRefusal => StatelessEnvelopeDisposition::ValueRefusal,
                EntropyDisposition::PreEffectFailure
                | EntropyDisposition::SettledPostEffectFailure
                | EntropyDisposition::AmbiguousInFlightFailure => {
                    StatelessEnvelopeDisposition::PreEffectFailure
                }
            },
            Self::EntropyDeclaration(_) | Self::HashingDeclaration(_) => {
                StatelessEnvelopeDisposition::PreEffectFailure
            }
            Self::Hashing(error) => match error.disposition() {
                HashingDisposition::ValueRefusal => StatelessEnvelopeDisposition::ValueRefusal,
                HashingDisposition::PreEffectFailure
                | HashingDisposition::SettledPostEffectFailure
                | HashingDisposition::AmbiguousInFlightFailure => {
                    StatelessEnvelopeDisposition::PreEffectFailure
                }
            },
            Self::ConcreteRefusal(detail) => match detail {
                ElgamalBls12_381RefusalDetail::OutputProductEncode { .. } => {
                    StatelessEnvelopeDisposition::PreEffectFailure
                }
                ElgamalBls12_381RefusalDetail::InputReceiptDecode { .. }
                | ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds { .. }
                | ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial
                | ElgamalBls12_381RefusalDetail::MalformedGroupElement { .. }
                | ElgamalBls12_381RefusalDetail::IdentityGroupElement { .. }
                | ElgamalBls12_381RefusalDetail::InvalidSchnorrPop
                | ElgamalBls12_381RefusalDetail::DegenerateWrapCoins
                | ElgamalBls12_381RefusalDetail::TrivialTargetElement
                | ElgamalBls12_381RefusalDetail::KeyPairMismatch
                | ElgamalBls12_381RefusalDetail::MalformedCiphertext
                | ElgamalBls12_381RefusalDetail::HashToScalarFailed => {
                    StatelessEnvelopeDisposition::ValueRefusal
                }
            },
        }
    }

    /// Maps this cause strictly onto pre-effect [`EnvelopeDisposition::ValueRefusal`] or [`EnvelopeDisposition::PreEffectFailure`] (`CR-04`, `CR-07`).
    #[must_use]
    pub fn envelope_disposition(&self) -> EnvelopeDisposition {
        match self.stateless_disposition() {
            StatelessEnvelopeDisposition::ValueRefusal => EnvelopeDisposition::ValueRefusal,
            StatelessEnvelopeDisposition::PreEffectFailure => EnvelopeDisposition::PreEffectFailure,
        }
    }

    /// Borrows the preserved inner [`EntropyError`] when `self` is [`Self::Entropy`], or `None` otherwise (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn entropy_error(&self) -> Option<&EntropyError> {
        match self {
            Self::Entropy(error) => Some(error),
            Self::EntropyDeclaration(_)
            | Self::Hashing(_)
            | Self::HashingDeclaration(_)
            | Self::ConcreteRefusal(_) => None,
        }
    }

    /// Borrows the preserved inner [`EntropyDeclarationError`] when `self` is [`Self::EntropyDeclaration`], or `None` otherwise (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError> {
        match self {
            Self::EntropyDeclaration(error) => Some(error),
            Self::Entropy(_)
            | Self::Hashing(_)
            | Self::HashingDeclaration(_)
            | Self::ConcreteRefusal(_) => None,
        }
    }

    /// Borrows the preserved inner [`HashingError`] when `self` is [`Self::Hashing`], or `None` otherwise (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn hashing_error(&self) -> Option<&HashingError> {
        match self {
            Self::Hashing(error) => Some(error),
            Self::Entropy(_)
            | Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ConcreteRefusal(_) => None,
        }
    }

    /// Borrows the preserved inner [`HashingDeclarationError`] when `self` is [`Self::HashingDeclaration`], or `None` otherwise (`CR-04`, `CR-07`).
    #[must_use]
    pub const fn hashing_declaration_error(&self) -> Option<&HashingDeclarationError> {
        match self {
            Self::HashingDeclaration(error) => Some(error),
            Self::Entropy(_)
            | Self::EntropyDeclaration(_)
            | Self::Hashing(_)
            | Self::ConcreteRefusal(_) => None,
        }
    }

    /// Projects the concrete [`ElgamalBls12_381RefusalDetail`] when `self` is [`Self::ConcreteRefusal`], or `None` otherwise (`CR-04`).
    #[must_use]
    pub const fn concrete_refusal(&self) -> Option<ElgamalBls12_381RefusalDetail> {
        match self {
            Self::ConcreteRefusal(detail) => Some(*detail),
            Self::Entropy(_)
            | Self::EntropyDeclaration(_)
            | Self::Hashing(_)
            | Self::HashingDeclaration(_) => None,
        }
    }

    /// Recovers a nested opaque inner-member error `E` by reference from [`Self::Entropy`] or [`Self::Hashing`] without cloning or altering the inner error (`CR-04`, `CR-07`).
    #[must_use]
    pub fn downcast_inner_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::Entropy(error) => error.downcast_member_source::<E>(),
            Self::Hashing(error) => error.downcast_member_source::<E>(),
            Self::EntropyDeclaration(_)
            | Self::HashingDeclaration(_)
            | Self::ConcreteRefusal(_) => None,
        }
    }
}

impl PartialEq for ElgamalBls12_381ArkworksErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Entropy(left), Self::Entropy(right)) => left == right,
            (Self::EntropyDeclaration(left), Self::EntropyDeclaration(right)) => left == right,
            (Self::Hashing(left), Self::Hashing(right)) => left == right,
            (Self::HashingDeclaration(left), Self::HashingDeclaration(right)) => left == right,
            (Self::ConcreteRefusal(left), Self::ConcreteRefusal(right)) => left == right,
            (
                Self::Entropy(_),
                Self::EntropyDeclaration(_)
                | Self::Hashing(_)
                | Self::HashingDeclaration(_)
                | Self::ConcreteRefusal(_),
            )
            | (
                Self::EntropyDeclaration(_),
                Self::Entropy(_)
                | Self::Hashing(_)
                | Self::HashingDeclaration(_)
                | Self::ConcreteRefusal(_),
            )
            | (
                Self::Hashing(_),
                Self::Entropy(_)
                | Self::EntropyDeclaration(_)
                | Self::HashingDeclaration(_)
                | Self::ConcreteRefusal(_),
            )
            | (
                Self::HashingDeclaration(_),
                Self::Entropy(_)
                | Self::EntropyDeclaration(_)
                | Self::Hashing(_)
                | Self::ConcreteRefusal(_),
            )
            | (
                Self::ConcreteRefusal(_),
                Self::Entropy(_)
                | Self::EntropyDeclaration(_)
                | Self::Hashing(_)
                | Self::HashingDeclaration(_),
            ) => false,
        }
    }
}

impl Eq for ElgamalBls12_381ArkworksErrorCause {}

impl fmt::Display for ElgamalBls12_381ArkworksErrorCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::Entropy(error) => write!(f, "{kind_name}: {error}"),
            Self::EntropyDeclaration(error) => write!(f, "{kind_name}: {error}"),
            Self::Hashing(error) => write!(f, "{kind_name}: {error}"),
            Self::HashingDeclaration(error) => write!(f, "{kind_name}: {error}"),
            Self::ConcreteRefusal(detail) => write!(f, "{kind_name}: {detail}"),
        }
    }
}
