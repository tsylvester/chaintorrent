//! `CipherCause` inspection, opaque member-source downcasting, outer equality, and `CipherRecoveredSingleUseInputs` projections, form-descriptor-only diagnostics, and constant-time test equality for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProduct,
};

use crate::declaration::{CipherIdentifier, CipherIvFormDescriptor, SingleUseCipherIvProduct};

use super::interface::{
    CipherCause, CipherCauseKind, CipherDisposition, CipherMemberErrorRef,
    CipherRecoveredSingleUseInputs, CipherRefusalDetail, CipherStdErrorSourceRef,
};

impl CipherCause {
    /// Classifies which closed arm this cause carries.
    #[must_use]
    pub const fn kind(&self) -> CipherCauseKind {
        match self {
            Self::MemberSource { .. } => CipherCauseKind::MemberSource,
            Self::FamilyRefusal(_) => CipherCauseKind::FamilyRefusal,
        }
    }

    /// Returns the concrete or adapter [`CipherIdentifier`] on [`Self::MemberSource`] and `None` on [`Self::FamilyRefusal`].
    #[must_use]
    pub const fn member_identifier(&self) -> Option<CipherIdentifier> {
        match self {
            Self::MemberSource {
                member_identifier, ..
            } => Some(*member_identifier),
            Self::FamilyRefusal(_) => None,
        }
    }

    /// Borrows the [`CipherRefusalDetail`] on [`Self::FamilyRefusal`] and returns `None` on [`Self::MemberSource`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&CipherRefusalDetail> {
        match self {
            Self::MemberSource { .. } => None,
            Self::FamilyRefusal(detail) => Some(detail),
        }
    }

    /// Borrows the opaque [`CipherMemberErrorRef`] on [`Self::MemberSource`] and returns `None` on [`Self::FamilyRefusal`].
    #[must_use]
    pub fn member_source(&self) -> Option<CipherMemberErrorRef<'_>> {
        match self {
            Self::MemberSource { source, .. } => Some(&**source),
            Self::FamilyRefusal(_) => None,
        }
    }

    /// Reference-downcasts the opaque member error source to concrete member error type `E` on [`Self::MemberSource`].
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::MemberSource { source, .. } => {
                let err_ref: CipherStdErrorSourceRef<'_> = &**source;
                err_ref.downcast_ref::<E>()
            }
            Self::FamilyRefusal(_) => None,
        }
    }

    /// Returns `true` when `disposition` is lifecycle-compatible with this cause.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: CipherDisposition) -> bool {
        match self {
            Self::MemberSource { .. } => true,
            Self::FamilyRefusal(detail) => detail.admits_disposition(disposition),
        }
    }

    /// Returns `true` when this cause and `disposition` permit returning unconsumed single-use inputs by move.
    #[must_use]
    pub const fn admits_single_use_recovery(&self, disposition: CipherDisposition) -> bool {
        match self {
            Self::MemberSource { .. } => disposition.admits_single_use_recovery(),
            Self::FamilyRefusal(detail) => detail.admits_single_use_recovery(disposition),
        }
    }
}

impl PartialEq for CipherCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    member_identifier: lhs,
                    ..
                },
                Self::MemberSource {
                    member_identifier: rhs,
                    ..
                },
            ) => lhs == rhs,
            (Self::FamilyRefusal(lhs), Self::FamilyRefusal(rhs)) => lhs == rhs,
            (Self::MemberSource { .. }, Self::FamilyRefusal(_))
            | (Self::FamilyRefusal(_), Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for CipherCause {}

impl Display for CipherCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => write!(
                f,
                "cipher member {} error: {source}",
                member_identifier.name()
            ),
            Self::FamilyRefusal(detail) => Display::fmt(detail, f),
        }
    }
}

impl CipherRecoveredSingleUseInputs {
    /// Returns `true` when neither `piece_group_key` nor `initialization_vector` is present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.piece_group_key.is_none() && self.initialization_vector.is_none()
    }

    /// Returns `true` when an unconsumed [`SingleUsePieceGroupKeyProduct`] is present.
    #[must_use]
    pub const fn has_piece_group_key(&self) -> bool {
        self.piece_group_key.is_some()
    }

    /// Returns `true` when an unconsumed [`SingleUseCipherIvProduct`] is present.
    #[must_use]
    pub const fn has_initialization_vector(&self) -> bool {
        self.initialization_vector.is_some()
    }

    /// Projects the closed [`PieceGroupKeyFormDescriptor`] without consuming wrappers or reading secret bytes.
    #[must_use]
    pub fn piece_group_key_form(&self) -> Option<PieceGroupKeyFormDescriptor> {
        self.piece_group_key
            .as_ref()
            .map(SingleUsePieceGroupKeyProduct::form_descriptor)
    }

    /// Projects the closed [`CipherIvFormDescriptor`] without consuming wrappers or reading wrapped bytes.
    #[must_use]
    pub fn initialization_vector_form(&self) -> Option<CipherIvFormDescriptor> {
        self.initialization_vector
            .as_ref()
            .map(SingleUseCipherIvProduct::form_descriptor)
    }
}

impl Debug for CipherRecoveredSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherRecoveredSingleUseInputs")
            .field(
                "piece_group_key_form",
                &self
                    .piece_group_key_form()
                    .map(PieceGroupKeyFormDescriptor::name),
            )
            .field(
                "initialization_vector_form",
                &self
                    .initialization_vector_form()
                    .map(CipherIvFormDescriptor::name),
            )
            .finish()
    }
}

impl Display for CipherRecoveredSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let key_form = self
            .piece_group_key_form()
            .map_or("none", PieceGroupKeyFormDescriptor::name);
        let iv_form = self
            .initialization_vector_form()
            .map_or("none", CipherIvFormDescriptor::name);
        write!(
            f,
            "CipherRecoveredSingleUseInputs(piece_group_key_form={key_form}, initialization_vector_form={iv_form})"
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for CipherRecoveredSingleUseInputs {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let key_choice = match (&self.piece_group_key, &other.piece_group_key) {
            (Some(lhs), Some(rhs)) => lhs.ct_eq(rhs),
            (None, None) => subtle::Choice::from(1_u8),
            (Some(_), None) | (None, Some(_)) => subtle::Choice::from(0_u8),
        };
        let iv_choice = match (&self.initialization_vector, &other.initialization_vector) {
            (Some(lhs), Some(rhs)) => lhs.ct_eq(rhs),
            (None, None) => subtle::Choice::from(1_u8),
            (Some(_), None) | (None, Some(_)) => subtle::Choice::from(0_u8),
        };
        key_choice & iv_choice
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CipherRecoveredSingleUseInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CipherRecoveredSingleUseInputs {}
